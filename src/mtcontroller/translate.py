"""Translating texts composed by the server into another language (notifications, installation wizard, recovery details).

The source language is Czech and the code keeps composing Czech texts. Where a text leaves the browser (e-mail,
webhook) or the wizard sends it before login, it is translated here with the same dictionary and the same procedure
as in the interface (`trServer` in app.js): exact match → template with values {0}, {1}… → piece by piece.
A language without its own translation of a text falls back to English, not Czech.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Callable

SOURCE = "cs"
I18N_DIR = Path(__file__).resolve().parent / "i18n"
LANG_RE = re.compile(r"^[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$")
_PH = re.compile(r"\{(\d+)\}")
_PAREN = re.compile(r"^(.+) \((.+)\)$", re.S)
_cache: dict[tuple[str, str], tuple[tuple, "Translator | None"]] = {}


def _T(s: str) -> str:
    """Marks a text for translation for tools/i18n_py.py (even without diacritics), changes nothing itself."""
    return s


def valid_lang(code: str) -> bool:
    return bool(LANG_RE.match(code or ""))


def _read(path: Path) -> dict | None:
    try:
        j = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(j, dict) or not isinstance(j.get("strings"), dict):
        return None
    j["strings"] = {k: v for k, v in j["strings"].items() if isinstance(k, str) and isinstance(v, str) and v}
    return j


def load_dict(code: str, data_dir: Path | str | None = None) -> dict | None:
    """Language dictionary: the packaged one, with the own one from `<data_dir>/i18n` on top. Texts the language lacks are
    filled in by English (`fallback` = how many). None = the language does not exist."""
    if not valid_lang(code) or code in (SOURCE, "template"):
        return None
    bases = [I18N_DIR] + ([Path(data_dir) / "i18n"] if data_dir else [])
    out: dict | None = None
    for base in bases:
        j = _read(base / f"{code}.json")
        if j is None:
            continue
        if out is None:
            out = {"code": code, "language": str(j.get("language") or code), "locale": str(j.get("locale") or code),
                   "strings": dict(j["strings"])}
        else:
            out["strings"].update(j["strings"])
            out["language"] = str(j.get("language") or out["language"])
            out["locale"] = str(j.get("locale") or out["locale"])
    if out is None:
        return None
    out["fallback"] = 0
    if code != "en":
        en = load_dict("en", data_dir)
        if en:
            own = out["strings"]
            out["fallback"] = sum(1 for k in en["strings"] if k not in own)
            out["strings"] = {**en["strings"], **own}
    return out


def languages(data_dir: Path | str | None = None) -> list[dict]:
    """Interface languages: Czech (source) and every dictionary in the package or in `<data_dir>/i18n`."""
    codes: set[str] = set()
    for base in [I18N_DIR] + ([Path(data_dir) / "i18n"] if data_dir else []):
        try:
            codes |= {p.stem for p in base.glob("*.json") if valid_lang(p.stem)}
        except OSError:
            pass
    out = [{"code": SOURCE, "language": "Čeština"}]
    for c in sorted(codes - {SOURCE, "template"}):
        d = load_dict(c, data_dir)
        if d:
            n = len(d["strings"])
            # done = what percentage of texts the language has of its own (the rest is English)
            out.append({"code": c, "language": d["language"], "done": round(100 * (n - d["fallback"]) / n) if n else 0})
    return out


class Translator:
    def __init__(self, strings: dict[str, str]) -> None:
        self.d = strings
        self.by_head: dict[str, list] = {}
        self.any: list = []
        for key, val in strings.items():
            if not val or not _PH.search(key):
                continue
            order = [int(n) for n in _PH.findall(key)]
            rx = re.compile("(.*?)".join(re.escape(p) for p in _PH.split(key)[::2]), re.S)
            head = key[: _PH.search(key).start()][:4]
            item = (key, val, rx, order, len(_PH.sub("", key)))
            (self.by_head.setdefault(head, []) if len(head) == 4 else self.any).append(item)
        for lst in [self.any, *self.by_head.values()]:
            lst.sort(key=lambda it: -it[4])            # templates with the longest fixed text first

    def _pattern(self, text: str, depth: int, semi: bool = False) -> str | None:
        for lst in (self.by_head.get(text[:4], []), self.any):
            for key, val, rx, order, lit in lst:
                if semi and "; " not in key:
                    continue
                m = rx.fullmatch(text)
                if not m:
                    continue
                vals: dict[int, str] = {}
                ok = True
                for i, n in enumerate(order):
                    raw = m.group(i + 1)
                    # a single capitalized word is most likely a name entered by the user – do not translate
                    own = bool(raw) and " " not in raw and raw[0] != raw[0].lower()
                    vals[n] = self.tr(raw, depth + 1) if depth < 3 and not own else raw
                    # a template with almost no fixed text ("on {0}") must not swallow a whole untranslated sentence
                    if lit <= 8 and vals[n] == raw and len(raw.split(" ")) > 3:
                        ok = False
                if ok:
                    return _PH.sub(lambda x: vals.get(int(x.group(1)), x.group(0)), val)
        return None

    def _one(self, text: str, depth: int) -> str | None:
        if text in self.d:
            return self.d[text]
        hit = self._pattern(text, depth)
        if hit is not None:
            return hit
        low = text[0].lower() + text[1:]
        if low != text:
            t = self.d.get(low) or self._pattern(low, depth)
            if t:
                return t[0].upper() + t[1:]
        return None

    def _split(self, text: str, sep: str, depth: int) -> str | None:
        if sep not in text or depth > 3:
            return None
        parts = text.split(sep)
        out = [self.tr(p, depth + 1) for p in parts]
        return sep.join(out) if out != parts else None

    def tr(self, text: str, depth: int = 0) -> str:
        if not isinstance(text, str) or len(text) < 2 or len(text) > 2000:
            return text
        if text in self.d:
            return self.d[text]
        if "\n" in text:                                # a multi-line text (recovery details) goes line by line
            return "\n".join(self.tr(x, depth) for x in text.split("\n"))
        if "; " in text:
            own = self._pattern(text, depth, True) or self._pattern(text[0].lower() + text[1:], depth, True)
            if own is not None:
                return own
            lst = self._split(text, "; ", depth)
            if lst is not None:
                return lst
        whole = self._one(text, depth)
        if whole is not None:
            return whole
        core = text.strip()
        if core != text:
            t = self.tr(core, depth)
            return text if t == core else text.replace(core, t, 1)
        for sep in (": ", " · ", " – ", " → "):
            t = self._split(text, sep, depth)
            if t is not None:
                return t
        m = _PAREN.match(text) if depth < 3 else None
        if m:
            a, b = self.tr(m.group(1), depth + 1), self.tr(m.group(2), depth + 1)
            if a != m.group(1) or b != m.group(2):
                return f"{a} ({b})"
        return text


def translator(lang: str | None, data_dir: Path | str | None = None) -> Callable[[str], str]:
    """Function text → text in the given language. Czech, an unknown or damaged language = unchanged."""
    if not lang or lang == SOURCE or not valid_lang(lang):
        return lambda s: s
    files = [b / f"{c}.json" for b in [I18N_DIR] + ([Path(data_dir) / "i18n"] if data_dir else []) for c in {lang, "en"}]
    stamp = tuple(sorted((str(f), f.stat().st_mtime_ns) for f in files if f.exists()))
    key = (lang, str(data_dir or ""))
    hit = _cache.get(key)
    if hit is None or hit[0] != stamp:
        d = load_dict(lang, data_dir) or (load_dict("en", data_dir) if lang != "en" else None)
        hit = (stamp, Translator(d["strings"]) if d else None)
        _cache[key] = hit
    return hit[1].tr if hit[1] else (lambda s: s)
