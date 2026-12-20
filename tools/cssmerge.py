#!/usr/bin/env python3
"""Merges layered duplicates in a hand-written stylesheet without changing the cascade.

    python3 tools/cssmerge.py src/mtcontroller/web/static/style.css out.css

Run it after a restyle that was appended as a new layer of overrides ("Look 2", "Look 3"), review the diff and
replace the stylesheet with the result.

1. A declaration in an earlier rule that a later rule with the same selector (same @media context) sets again is
   dead – removed.
2. Declarations of a later duplicate move up into the first rule with that selector when no rule in between could
   start winning: only a rule of EQUAL specificity and importance with a related property can change the outcome
   (higher specificity wins before and after, lower loses before and after), so any such rule blocks the move –
   whatever its selector. Declarations keep their relative order.
"""
import re, sys

src = open(sys.argv[1]).read()

# ---------- parsing ----------
class Item:  # kind: comment | rule | at | raw
    def __init__(s, kind, gap, text, prelude=None, body=None, children=None):
        s.kind, s.gap, s.text, s.prelude, s.body, s.children = kind, gap, text, prelude, body, children
        s.dirty = False

def find_block_end(s, i):
    """i at '{' → index of the matching '}'."""
    d = 0
    while i < len(s):
        c = s[i]
        if c == '/' and s[i:i+2] == '/*':
            i = s.index('*/', i) + 2; continue
        if c in '"\'':
            j = i + 1
            while s[j] != c:
                j += 2 if s[j] == '\\' else 1
            i = j + 1; continue
        if c == '{': d += 1
        elif c == '}':
            d -= 1
            if d == 0: return i
        i += 1
    raise ValueError("unbalanced")

def parse(s):
    items, i, n = [], 0, len(s)
    while i < n:
        j = i
        while j < n and s[j].isspace(): j += 1
        gap = s[i:j]
        if j >= n:
            items.append(Item('raw', gap, '')); break
        if s[j:j+2] == '/*':
            k = s.index('*/', j) + 2
            items.append(Item('comment', gap, s[j:k])); i = k; continue
        # prelude up to '{'
        k = j
        while s[k] != '{':
            if s[k:k+2] == '/*': k = s.index('*/', k) + 2; continue
            if s[k] in '"\'':
                q = s[k]; k += 1
                while s[k] != q: k += 2 if s[k] == '\\' else 1
            if s[k] == ';' and s[j] == '@':   # @import …;
                break
            k += 1
        if s[k] == ';':
            items.append(Item('raw', gap, s[j:k+1])); i = k + 1; continue
        e = find_block_end(s, k)
        prelude, body, text = s[j:k].strip(), s[k+1:e], s[j:e+1]
        if prelude.startswith('@media') or prelude.startswith('@supports'):
            items.append(Item('at', gap, text, prelude, body, parse(body)))
        elif prelude.startswith('@'):
            items.append(Item('raw', gap, text))
        else:
            items.append(Item('rule', gap, text, prelude, body))
        i = e + 1
    return items

def split_top(s, sep):
    out, d, cur, i = [], 0, [], 0
    while i < len(s):
        c = s[i]
        if c in '"\'':
            j = i + 1
            while s[j] != c: j += 2 if s[j] == '\\' else 1
            cur.append(s[i:j+1]); i = j + 1; continue
        if s[i:i+2] == '/*':
            j = s.index('*/', i) + 2; cur.append(s[i:j]); i = j; continue
        if c in '([': d += 1
        elif c in ')]': d -= 1
        if c == sep and d == 0:
            out.append(''.join(cur)); cur = []
        else: cur.append(c)
        i += 1
    out.append(''.join(cur)); return out

class Decl:
    def __init__(s, raw):
        s.raw = raw.strip()
        body = re.sub(r'/\*.*?\*/', '', s.raw, flags=re.S).strip()
        s.comment_only = not body
        if s.comment_only: s.prop = s.value = ''; s.imp = False; return
        p, _, v = body.partition(':')
        s.prop, s.value = p.strip().lower() if not p.strip().startswith('--') else p.strip(), v.strip()
        s.imp = s.value.lower().replace(' ', '').endswith('!important')

def decls(body):
    return [Decl(x) for x in split_top(body, ';') if x.strip()]

# ---------- specificity ----------
LEGACY_PE = {'before', 'after', 'first-line', 'first-letter'}
def spec(sel):
    a = b = c = 0
    i, n = 0, len(sel)
    while i < n:
        ch = sel[i]
        if ch == '#':
            m = re.match(r'#[\w\\-]+', sel[i:]); a += 1; i += m.end(); continue
        if ch == '.':
            m = re.match(r'\.[\w\\-]+', sel[i:]); b += 1; i += m.end(); continue
        if ch == '[':
            d = 0; j = i
            while True:
                if sel[j] in '"\'':
                    q = sel[j]; j += 1
                    while sel[j] != q: j += 1
                elif sel[j] == '[': d += 1
                elif sel[j] == ']':
                    d -= 1
                    if d == 0: break
                j += 1
            b += 1; i = j + 1; continue
        if ch == ':':
            if sel[i:i+2] == '::':
                m = re.match(r'::[\w-]+', sel[i:]); c += 1; i += m.end()
                if i < n and sel[i] == '(':
                    i = close_paren(sel, i) + 1
                continue
            m = re.match(r':([\w-]+)', sel[i:]); name = m.group(1).lower(); i += m.end()
            arg = None
            if i < n and sel[i] == '(':
                e = close_paren(sel, i); arg = sel[i+1:e]; i = e + 1
            if name in LEGACY_PE: c += 1
            elif name == 'where': pass
            elif name in ('is', 'not', 'has', 'matches'):
                mx = max((spec(x.strip()) for x in split_top(arg, ',')), default=(0, 0, 0))
                a += mx[0]; b += mx[1]; c += mx[2]
            elif name in ('nth-child', 'nth-last-child') and arg and ' of ' in arg:
                mx = max(spec(x.strip()) for x in split_top(arg.split(' of ', 1)[1], ','))
                a += mx[0]; b += 1 + mx[1]; c += mx[2]
            else: b += 1
            continue
        m = re.match(r'[a-zA-Z][\w-]*', sel[i:])
        if m: c += 1; i += m.end(); continue
        i += 1
    return (a, b, c)

def close_paren(s, i):
    d = 0
    while True:
        if s[i] == '(': d += 1
        elif s[i] == ')':
            d -= 1
            if d == 0: return i
        i += 1

# ---------- related properties ----------
FAMILIES = [
    ('inset', 'top', 'right', 'bottom', 'left'), ('gap', 'row-gap', 'column-gap', 'grid-gap', 'grid-row-gap', 'grid-column-gap'),
    ('font', 'line-height'), ('place-', 'align-', 'justify-'), ('border', 'outline'), ('width', 'inline-size'),
    ('height', 'block-size'), ('min-width', 'min-inline-size'), ('max-width', 'max-inline-size'),
    ('min-height', 'min-block-size'), ('max-height', 'max-block-size'), ('columns', 'column-'), ('text-decoration',),
    ('grid',), ('flex',), ('overflow',), ('background',), ('margin',), ('padding',), ('transition',), ('animation',),
    ('list-style',), ('mask',), ('scroll-',), ('-webkit-',), ('white-space', 'text-wrap'), ('container',),
]
def fam(p):
    for k, f in enumerate(FAMILIES):
        if any(p == x or p.startswith(x) for x in f): return k
    return None
def related(p, q):
    if p == q: return True
    if p.startswith('--') or q.startswith('--'): return False
    if p == 'all' or q == 'all': return True
    if p.startswith(q + '-') or q.startswith(p + '-'): return True
    fp = fam(p)
    return fp is not None and fp == fam(q)

# ---------- can two selectors match the same element? (only sound "no" answers) ----------
def subject(sel):
    d, last = 0, 0
    for i, ch in enumerate(sel):
        if ch in '([': d += 1
        elif ch in ')]': d -= 1
        elif d == 0 and ch in ' >+~': last = i + 1
    comp = sel[last:]
    flat = re.sub(r'\([^()]*(\([^()]*\)[^()]*)*\)', '', comp)   # arguments of :not(), :is()… say nothing certain
    flat = re.sub(r'\[[^\]]*\]', '', flat)
    tag = re.match(r'[a-zA-Z][\w-]*', flat)
    pe = re.search(r'::([\w-]+)', flat) or re.search(r':(before|after|first-line|first-letter)\b', flat)
    return (tag.group(0).lower() if tag else None, set(re.findall(r'#([\w-]+)', flat)), pe.group(1).lower() if pe else None)

def may_comatch(x, y):
    tx, ix, px = subject(x); ty, iy, py = subject(y)
    if px != py: return False                    # different boxes (element vs ::before vs ::after)
    if tx and ty and tx != ty: return False      # different element types
    if ix and iy and ix != iy: return False      # an element has one id
    return True

# ---------- collect rules ----------
items = parse(src)
rules = []   # flat, in source order
def walk(lst, ctx):
    for it in lst:
        if it.kind == 'rule':
            sels = [re.sub(r'\s+', ' ', x.strip()) for x in split_top(it.prelude, ',')]
            it.key = (ctx, tuple(sorted(sels))); it.specs = {spec(x) for x in sels}; it.sels = [(x, spec(x)) for x in sels]
            it.decls = decls(it.body); it.seq = len(rules); it.opaque = False
            rules.append(it)
        elif it.kind == 'at':
            walk(it.children, re.sub(r'\s+', ' ', it.prelude))
walk(items, '')

groups = {}
for r in rules: groups.setdefault(r.key, []).append(r)
dups_before = sum(1 for g in groups.values() if len(g) > 1)
removed = moved = blocked = 0

# step 1: dead declarations – every selector of the rule gets the same property again from a later rule that
# contains that very selector (same context): the later one always wins where the earlier one applied
by_sel = {}
for r in rules:
    for x, _sp in r.sels: by_sel.setdefault((r.key[0], x), []).append(r)
for e in rules:
    keep = []
    for d in e.decls:
        if d.comment_only: keep.append(d); continue
        dead = all(any(L.seq > e.seq and any((not l.comment_only) and l.prop == d.prop and (l.imp or not d.imp) for l in L.decls)
                       for L in by_sel[(e.key[0], x)]) for x, _sp in e.sels)
        if dead: removed += 1; e.dirty = True
        else: keep.append(d)
    e.decls = keep

# step 2: move declarations of later duplicates up into the first one
def blockers(first, late, d):
    for R in rules[first.seq + 1: late.seq]:
        if not (R.specs & late.specs): continue
        if not any(sa == sb and may_comatch(xa, xb) for xa, sa in R.sels for xb, sb in late.sels): continue
        for r in R.decls:
            if not r.comment_only and r.imp == d.imp and related(r.prop, d.prop) \
                    and not (r.prop == d.prop and r.value == d.value): return True   # the same value: no difference who wins
    return False

for g in sorted(groups.values(), key=lambda g: g[0].seq):
    if len(g) < 2: continue
    first = g[0]
    for late in g[1:]:
        stay, go = [], []
        for d in late.decls:
            if d.comment_only: stay.append(d); continue
            if any(related(d.prop, s.prop) for s in stay if not s.comment_only) or blockers(first, late, d):
                stay.append(d); blocked += 1
            else: go.append(d)
        if go:
            first.decls += go; late.decls = stay; first.dirty = late.dirty = True; moved += len(go)

# ---------- emit ----------
def fmt(it, indent):
    ds = [d.raw + ('' if d.raw.endswith('*/') else ';') for d in it.decls]
    if any('\n' in d for d in ds) or '\n' in it.prelude:
        return it.prelude + " {\n" + "".join(f"{indent}  {d}\n" for d in ds) + indent + "}"
    lines, cur = [], it.prelude + " {"
    for d in ds:                       # packed like the hand-written rules: continuation lines indented by two
        if len(indent) + len(cur) + 1 + len(d) > 124 and cur.strip() != it.prelude + " {":
            lines.append(cur); cur = indent + "  " + d
        else: cur += " " + d
    lines.append(cur + " }")
    return "\n".join(lines)

def emit(lst, indent=''):
    out = []
    for it in lst:
        if it.kind == 'rule':
            if not [d for d in it.decls if not d.comment_only] and it.dirty: continue
            out.append(it.gap + (fmt(it, indent) if it.dirty else it.text))
        elif it.kind == 'at':
            inner = emit(it.children, indent + '  ')
            if not inner.strip(): continue
            changed = any(c.dirty for c in it.children if c.kind == 'rule')
            out.append(it.gap + (it.prelude + " {" + inner.rstrip() + "\n" + indent + "}" if changed else it.text))
        else:
            out.append(it.gap + it.text)
    return "".join(out)

res = emit(items)
res = re.sub(r'\n{3,}', '\n\n', res)
open(sys.argv[2], 'w').write(res)
g2 = {}
for r in rules:
    if [d for d in r.decls if not d.comment_only]: g2.setdefault(r.key, []).append(r)
print(f"rules {len(rules)}, duplicate selectors {dups_before} -> {sum(1 for g in g2.values() if len(g) > 1)}; "
      f"dead declarations removed {removed}, moved {moved}, left in place {blocked}; "
      f"lines {src.count(chr(10))} -> {res.count(chr(10))}")
