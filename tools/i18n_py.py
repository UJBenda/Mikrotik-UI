"""Listing of texts the server (Python) composes and the interface shows: error messages, alerts, check findings…

The server stays Czech (source language); the browser translates these texts with the same dictionary as its own –
by a template where values are replaced by {0}, {1}, … (see trServer in app.js). The templates are extracted from
the code here:

- f-string → literals + {n} for each expression; string concatenation with + is taken as one text,
- a text is taken when it is Czech (has a háček/čárka), is an argument of an exception / of the `_err` function, or
  is marked with a `_T("…")` call,
- docstrings, SQL, logging, RouterOS scripts, regular expressions and texts without letters are skipped.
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
FORCE = {"_T"}                              # a text marked for translation (even without diacritics): _T("Typ"), _T(f"Adresa: {x}")
SKIP_FILES = {"cli.py", "migrate.py"}       # the command line and migrations talk to the server operator, not into the interface


def _template(node: ast.AST, n: list[int]) -> str | None:
    """String expression → template, None if it is not a string."""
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
            body[0].value.value = ""        # docstring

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
            return True                    # regular expression
        if self.skip or SQL.match(t) or not re.search(r"[^\W\d_]{2}", re.sub(r"\{\d+\}", "", t)):
            return True
        if self.force:
            self.keys.append(t)
            return True
        if CZ.search(t) or (self.err and " " in t.strip()):
            if t.strip().startswith(("/", ":", "{")) and not CZ.search(t):
                return True                # RouterOS command
            self.keys.append(t)
        return True

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if isinstance(node.op, ast.Add) and _template(node, [0]) is not None:
            self._take(node)
            self._parts(node)
            return
        self.generic_visit(node)

    def _parts(self, node: ast.AST) -> None:
        """Operands of a concatenation that are not a plain string (a condition with texts) carry their own keys."""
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
        force, self.force = self.force, 0  # the mark applies to the whole text, not to the expressions inside
        for v in node.values:              # texts inside expressions (conditions) are separate keys
            if isinstance(v, ast.FormattedValue):
                self.visit(v.value)
        self.force = force

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and node.value:
            self._take(node)


def py_keys(root: Path, only: set[str] | None = None) -> list[str]:
    """Texts from all modules; `only` = only from the listed files (installation wizard)."""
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
