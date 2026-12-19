#!/usr/bin/env python3
"""Screenshots of the UI for the README, against the captured API fixture (no server, no database).

    python3 tools/screenshots.py [output directory, default docs/screenshots]

Needs Playwright for Python and a Chrome/Chromium binary (development only – not a runtime dependency):
MTC_CHROME=/usr/bin/chromium python3 tools/screenshots.py
The data is the made-up network from tests/ui/api-fixture.json; the interface is rendered in English.
Every section is also checked for errors in the browser console (exit code 1).
"""
import asyncio
import json
import os
import pathlib
import re
import sys

from playwright.async_api import async_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
STATIC = ROOT / "src/mtcontroller/web/static"
I18N = ROOT / "src/mtcontroller/i18n"
OUT = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "docs/screenshots"
RESP = json.load(open(ROOT / "tests/ui/api-fixture.json"))["responses"]
CHROME = os.environ.get("MTC_CHROME") or next(
    (p for p in ("/usr/bin/chromium", "/usr/bin/google-chrome", "/usr/bin/chromium-browser") if os.path.exists(p)), None)
TYPES = {".css": "text/css", ".js": "application/javascript", ".html": "text/html", ".json": "application/json"}
# (file, section in the left menu, what to click then – a CSS selector or None)
SHOTS = [("overview", "dash", None), ("map", "map", None), ("devices", "devices", None),
         ("device-detail", "devices", "#view-devices table tbody tr"), ("ports", "ports", None),
         ("wireless-link", "links", None), ("clients", "clients", None), ("logs", "logs", None),
         ("firewall", "firewall", None)]
errors: list[str] = []


def norm(p: str) -> str:
    """The same simplification of query strings as tests/ui/uitest.js."""
    p = re.sub(r"/ports/at\?t=.*$", "/ports/at", p)
    p = re.sub(r"/infra-at\?at=.*$", "/infra-at", p)
    p = re.sub(r"/port-traffic/port\?.*$", "/port-traffic/port", p)
    return re.sub(r"/adoption-rejections\?.*$", "/adoption-rejections", p)


async def handle(route) -> None:
    req = route.request
    rest = req.url.split("//", 1)[1]
    p = rest[rest.index("/"):]
    if p.startswith("/static/") or p.startswith("/i18n/"):
        base, name = (STATIC, p[8:]) if p.startswith("/static/") else (I18N, p[6:])
        f = base / name.split("?")[0]
        if name.startswith("index.json"):
            return await route.fulfill(json=RESP.get("/i18n/index.json", {"languages": []}))
        if f.is_file() and base in f.resolve().parents:
            return await route.fulfill(path=str(f), content_type=TYPES.get(f.suffix, "application/octet-stream"))
        return await route.fulfill(status=404)
    if p == "/" or p[:2] in ("/?", "/#"):
        return await route.fulfill(path=str(STATIC / "index.html"), content_type="text/html")
    if p.startswith("/api/"):
        p = norm(p)
        if req.method != "GET":
            return await route.fulfill(json=RESP.get(req.method + " " + p, {"ok": True}))
        if re.search(r"/(timeline|logs)\?.*[?&]back=\d+", p):
            return await route.fulfill(json={"events": [], "total": 0})
        r = RESP.get(p)
        if r is None:
            return await route.fulfill(status=404, json={"detail": "not in the fixture"})
        if isinstance(r, dict) and r.get("__status"):
            return await route.fulfill(status=r["__status"], json=r)
        return await route.fulfill(json=r)
    await route.fulfill(status=404)


async def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    async with async_playwright() as pw:
        b = await pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        pg = await b.new_page(viewport={"width": 1440, "height": 900}, locale="en-GB")
        await pg.route("**/*", handle)
        pg.on("pageerror", lambda e: errors.append(str(e)[:300]))
        await pg.goto("http://mtc.test/")
        await pg.wait_for_timeout(1500)
        for name, view, click in SHOTS:
            await pg.keyboard.press("Escape")
            await pg.click(f"#nav-{view}")
            await pg.wait_for_timeout(1200)
            if click:
                await pg.locator(click).first.click()
                await pg.wait_for_timeout(1200)
            await pg.screenshot(path=str(OUT / f"{name}.png"))
            print(f"{name}.png")
        await b.close()
    for e in errors:
        print("page error:", e, file=sys.stderr)
    return 1 if errors else 0


sys.exit(asyncio.run(main()))
