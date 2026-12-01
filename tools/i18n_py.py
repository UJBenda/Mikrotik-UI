"""Výpis textů, které skládá server (Python) a rozhraní je zobrazuje: chybové hlášky, alerty, nálezy kontrol…

Server zůstává česky (zdrojový jazyk); prohlížeč tyhle texty překládá stejným slovníkem jako své vlastní – podle
šablony, kde jsou hodnoty nahrazené {0}, {1}, … (viz trServer v app.js). Tady se šablony z kódu vytahují:

- f-řetězec → literály + {n} za každý výraz; spojení řetězců přes + se bere jako jeden text,
- bere se text, který je česky (má háček/čárku), je argumentem výjimky / funkce `_err`, nebo je označený
  voláním `_T("…")`,
- vynechávají se dokumentační řetězce, SQL, logování, RouterOS skripty, regulární výrazy
  a texty bez písmen.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

CZ = re.compile(r"[áčďéěíňóřšťúůýžÁČĎÉĚÍŇÓŘŠŤÚŮÝŽ]")
SQL = re.compile(r"^\s*(SELECT|INSERT|UPDATE|DELETE|WITH|CREATE|ALTER|DROP|GRANT|SET|COPY|BEGIN|COMMIT)\b")
SKIP_CALLS = {"debug", "info", "warning", "error", "exception", "critical", "execute", "fetchone", "fetchall", "q", "compile",
              "getLogger", "print", "add_argument", "add_parser", "audit"}
ERR = re.compile(r"(Error|NotFound|Forbidden|Conflict|Failed|NoAnswer|Denied|Invalid|Timeout|Exception)$")
FORCE = {"_T"}                              # označený text k překladu (i bez diakritiky): _T("Typ"), _T(f"Adresa: {x}")
SKIP_FILES = {"cli.py", "migrate.py"}       # příkazová řádka a migrace mluví k provozovateli serveru, ne do rozhraní


def _template(node: ast.AST, n: list[int]) -> str | None:
    """Řetězcový výraz → šablona, None pokud to řetězec není."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        out = ""
        for v in node.values:
            if isinstance(v, ast.Constant):
                out += str(v.value)
            else:
                out += "{%d}" % n[0]
                n[0] += 1
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _template(node.left, n)
        if left is None:
            return None
        right = _template(node.right, n)
        if right is None:
            right = "{%d}" % n[0]
            n[0] += 1
        return left + right
    return None


class Visitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.keys: list[str] = []
        self.skip = 0
        self.err = 0
        self.force = 0

    def _doc(self, node: ast.AST) -> None:
        body = getattr(node, "body", None)
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
            body[0].value.value = ""        # dokumentační řetězec

    def visit_Module(self, node: ast.Module) -> None:
        self._doc(node)
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.AST) -> None:
        self._doc(node)
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_ClassDef = visit_FunctionDef

    def visit_Call(self, node: ast.Call) -> None:
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        if name in SKIP_CALLS or (isinstance(node.func, ast.Attribute) and getattr(node.func.value, "id", "") == "log"):
            self.skip += 1
            self.generic_visit(node)
            self.skip -= 1
            return
        if name in FORCE and isinstance(node.func, ast.Name):
            self.force += 1
            self.generic_visit(node)
            self.force -= 1
            return
        if ERR.search(name) or name == "_err":
            self.err += 1
            self.generic_visit(node)
            self.err -= 1
            return
        self.generic_visit(node)

    def _take(self, node: ast.AST) -> bool:
        t = _template(node, [0])
        if t is None:
            return False
        t = " ".join(t.split()) if "\n" in t else t
        if t.lstrip().startswith("(?"):
            return True                    # regulární výraz
        if self.skip or SQL.match(t) or not re.search(r"[^\W\d_]{2}", re.sub(r"\{\d+\}", "", t)):
            return True
        if self.force:
            self.keys.append(t)
            return True
        if CZ.search(t) or (self.err and " " in t.strip()):
            if t.strip().startswith(("/", ":", "{")) and not CZ.search(t):
                return True                # RouterOS příkaz
            self.keys.append(t)
        return True

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if isinstance(node.op, ast.Add) and _template(node, [0]) is not None:
            self._take(node)
            self._parts(node)
            return
        self.generic_visit(node)

    def _parts(self, node: ast.AST) -> None:
        """Operandy spojení, které nejsou prostý řetězec (podmínka s texty), nesou vlastní klíče."""
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            self._parts(node.left)
            self._parts(node.right)
        elif isinstance(node, ast.JoinedStr):
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    self.visit(v.value)
        elif not isinstance(node, ast.Constant):
            self.visit(node)

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        self._take(node)
        force, self.force = self.force, 0  # označení platí pro celý text, ne pro výrazy uvnitř
        for v in node.values:              # texty uvnitř výrazů (podmínky) jsou samostatné klíče
            if isinstance(v, ast.FormattedValue):
                self.visit(v.value)
        self.force = force

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and node.value:
            self._take(node)


def py_keys(root: Path, only: set[str] | None = None) -> list[str]:
    """Texty ze všech modulů; `only` = jen z vyjmenovaných souborů (průvodce instalací)."""
    keys: list[str] = []
    for f in sorted(root.rglob("*.py")):
        if f.name in SKIP_FILES or "sql" in f.parts or (only is not None and f.name not in only):
            continue
        v = Visitor()
        v.visit(ast.parse(f.read_text(encoding="utf-8")))
        keys += v.keys
    seen, out = set(), []
    for k in keys:
        k = k.strip()
        if k and k not in seen:
            seen.add(k)
            out.append(k)
    return out


if __name__ == "__main__":
    import json
    ks = py_keys(Path(__file__).resolve().parent.parent / "src/mtcontroller")
    print(len(ks))
    have = json.loads((Path(__file__).resolve().parent.parent / "src/mtcontroller/i18n/en.json").read_text(encoding="utf-8"))
    new = [k for k in ks if k not in have]
    print("nových:", len(new), "znaků:", sum(len(k) for k in new))
    for k in new[:40]:
        print("  ", k[:150])
