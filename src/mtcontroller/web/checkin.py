"""Endpoints for devices: adoption and check-in. Responses are RouterOS scripts.

Device authentication: `Authorization: Bearer <check-in key>` over TLS with a verified server certificate
(RouterOS fetch check-certificate).
Note: RouterOS scripting cannot compute the HMAC signature from the design, hence the bearer key (256 bits, only
the hash in the DB).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from .. import routeros, services
from ..services import NotFound, ServiceError
from .app import client_ip, get_state, json_response, script_response

log = logging.getLogger("mtc.checkin")
MAX_BODY = 16384
# refused adoption from the one-line command: a 200 response with a script that prints the reason on the device
# (/tool fetch on a 4xx ends only with "Status 400, Bad Request" and does not save the file with the script)
_ADOPT_ERR = 200


def _opts(state) -> routeros.FetchOpts:
    return routeros.fetch_opts(state.settings)


def _base(state) -> str:
    return f"https://{state.settings.web.checkin_host}"


async def _body(request: Request) -> bytes:
    body = await request.body()
    if len(body) > MAX_BODY:
        raise ServiceError("tělo požadavku je příliš velké")
    return body


def _bearer(request: Request) -> str:
    h = request.headers.get("authorization", "")
    return h[7:].strip() if h.lower().startswith("bearer ") else ""


async def adopt_stage1(request: Request) -> Response:
    st = get_state(request)
    token = request.path_params["token"]
    if len(token) > 100 or not await run_in_threadpool(services.adoption_token_valid, st.db, token):
        # 200 with a script: RouterOS fetch on a 4xx ends only with "Status 404" and the technician does not see why
        return script_response(routeros.error_script("adopcni token je neplatny, pouzity nebo prosly - vygeneruj novy prikaz"), _ADOPT_ERR)
    url = f"{_base(st)}/adopt/{token}/register"
    return script_response(routeros.adopt_stage1(url, _opts(st)))


async def adopt_register(request: Request) -> Response:
    st = get_state(request)
    token = request.path_params["token"]
    ip = client_ip(request)
    try:
        payload = services.parse_json_body(await _body(request), MAX_BODY)
        reg = await run_in_threadpool(services.register_device, st.db, st.box, token, payload, ip)
        await _auto_adopt(st, reg, ip)
    except NotFound as e:
        log.warning("adoption refused from %s: %s", ip, e)
        return script_response(routeros.error_script("adopcni token je neplatny, pouzity nebo prosly - vygeneruj novy prikaz"), _ADOPT_ERR)
    except ServiceError as e:
        log.warning("adoption refused from %s: %s", ip, e)
        return script_response(routeros.error_script(_ascii(str(e))), _ADOPT_ERR)
    script = routeros.adopt_stage2(f"{_base(st)}/api/checkin", reg.checkin_key, _opts(st))
    return script_response(script)


# --- default configuration: enrollment with the site key ---------------------------------------------

async def enroll_stage1(request: Request) -> Response:
    """A device with our default configuration enrolls (scheduler mtc-enroll)."""
    from .. import defaults

    st = get_state(request)
    key = request.path_params["key"]
    role = request.query_params.get("role", "")
    if role not in defaults.ROLES or not await run_in_threadpool(services.enroll_key_valid, st.db, key):
        return script_response(routeros.error_script("klic lokality je neplatny"), 404)
    return script_response(routeros.adopt_stage1(f"{_base(st)}/enroll/{key}/register", _opts(st), role))


async def enroll_register(request: Request) -> Response:
    st = get_state(request)
    key = request.path_params["key"]
    ip = client_ip(request)
    try:
        payload = services.parse_json_body(await _body(request), MAX_BODY)
        reg = await run_in_threadpool(services.register_device, st.db, st.box, "", payload, ip, key)
        await _auto_adopt(st, reg, ip)
    except NotFound as e:
        log.warning("check-in refused from %s: %s", ip, e)
        return script_response(routeros.error_script("klic lokality je neplatny"), 404)
    except ServiceError as e:
        log.warning("check-in refused from %s: %s", ip, e)
        return script_response(routeros.error_script(_ascii(str(e))), 400)
    return script_response(routeros.adopt_stage2(f"{_base(st)}/api/checkin", reg.checkin_key, _opts(st)))


async def enroll_default(request: Request) -> Response:
    """Default configuration for a running device (one-liner from the UI)."""
    from .. import defaults

    st = get_state(request)
    key, role = request.path_params["key"], request.path_params["role"]
    if role not in defaults.ROLES or not await run_in_threadpool(services.enroll_key_valid, st.db, key):
        return script_response(routeros.error_script("klic lokality je neplatny"), 404)
    return script_response(defaults.script(role, f"{_base(st)}/enroll/{key}?role={role}", _opts(st)))


async def enroll_prep(request: Request) -> Response:
    """Prepared configuration of one device (one-line command from the Prepare device wizard)."""
    from .. import prep

    st = get_state(request)
    key, pid = request.path_params["key"], request.path_params["pid"]
    try:
        body = await run_in_threadpool(prep.script_for_key, st.db, key, int(pid),
                                       f"{_base(st)}/enroll/{key}?role=switch", _opts(st))
    except NotFound:
        return script_response(routeros.error_script("klic lokality je neplatny nebo navrh neexistuje"), 404)
    except ServiceError as e:
        return script_response(routeros.error_script(_ascii(str(e))), 400)
    return script_response(body)


async def checkin(request: Request) -> Response:
    st = get_state(request)
    dev = await run_in_threadpool(services.lookup_device_by_key, st.db, _bearer(request))
    if not dev:
        return script_response(routeros.error_script("neplatny check-in klic"), 401)
    try:
        body = services.parse_json_body(await _body(request), MAX_BODY)
        script = await run_in_threadpool(services.checkin, st.db, st.settings, st.box, dev, body,
                                         client_ip(request))
    except ServiceError as e:
        return script_response(routeros.error_script(_ascii(str(e))), 400)
    return script_response(script)


async def ack(request: Request) -> Response:
    st = get_state(request)
    dev = await run_in_threadpool(services.lookup_device_by_key, st.db, _bearer(request))
    if not dev:
        return script_response("unauthorized\n", 401)
    try:
        cid = int(request.query_params.get("id", ""))
        status = request.query_params.get("status", "")
        ok = await run_in_threadpool(services.ack, st.db, dev, cid, status, client_ip(request))
    except (ValueError, ServiceError):
        return script_response("bad request\n", 400)
    if ok and status == "done":
        # deliver the next command or the change confirmation right away (the device finishes the script meanwhile)
        services.kick(st.db, st.settings, st.box, dev["tenant_id"], dev["id"], delay=3.0)
    return script_response("ok\n" if ok else "ignored\n")


async def bootstrap(request: Request) -> Response:
    """Takeover bootstrap – the device downloads it during the approved command."""
    from .. import takeover

    st = get_state(request)
    dev = await run_in_threadpool(services.lookup_device_by_key, st.db, _bearer(request))
    if not dev:
        return script_response(routeros.error_script("neplatny check-in klic"), 401)
    try:
        cid = int(request.query_params.get("id", ""))
        script = await run_in_threadpool(takeover.bootstrap_script, st.db, st.settings, st.box, dev, cid,
                                         client_ip(request))
    except (ValueError, ServiceError):
        return script_response(routeros.error_script("zadne probihajici prevzeti"), 404)
    return script_response(script)


async def pkg(request: Request) -> Response:
    """RouterOS package from the controller (device without internet) – only with the check-in key."""
    from starlette.responses import FileResponse

    from .. import pkgmirror

    st = get_state(request)
    dev = await run_in_threadpool(services.lookup_device_by_key, st.db, _bearer(request))
    if not dev:
        return script_response("unauthorized\n", 401)
    name = str(request.path_params["name"])
    path = pkgmirror.pkg_dir(st.settings.paths.data_dir) / name
    if not pkgmirror.FILE_RE.match(name) or not path.is_file():
        return script_response("not found\n", 404)
    return FileResponse(path, media_type="application/octet-stream", filename=name)


async def _auto_adopt(st, reg, ip) -> None:
    """Site with automatic adoption: approve at once; an error does not stop the adoption (it stays pending)."""
    try:
        await run_in_threadpool(services.auto_adopt, st.db, st.settings, st.box, st.providers, reg, ip)
    except services.ServiceError as e:
        log.warning("automatic adoption %s: %s", reg.device_id, e)


def _ascii(s: str) -> str:
    import unicodedata

    return unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()[:200]


# --- VPN invitation (public page on the check-in hostname) ---------------------------------------------------
# The employee opens the link, enters the verification code; the key and PSK are created in their browser (wgkit.js), the controller
# gets only the public key and the PSK. The link is valid 24 h, single use, invalidated after 5 wrong codes.
_VPN_STATIC = {"wgkit.js": "application/javascript", "invite.js": "application/javascript", "invite.css": "text/css"}
_VPN_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


def _vpn_headers() -> dict:
    return {"Content-Security-Policy": _VPN_CSP, "X-Frame-Options": "DENY", "Cache-Control": "no-store"}


async def vpn_invite_page(request: Request) -> Response:
    from pathlib import Path

    from .. import vpn

    st = get_state(request)
    try:
        info = await run_in_threadpool(vpn.invite_info, st.db, request.path_params["token"])
    except ServiceError as e:
        return Response(f"<!doctype html><meta charset=utf-8><title>VPN</title><p>{_html(str(e))}</p>", status_code=404,
                        media_type="text/html; charset=utf-8", headers=_vpn_headers())
    page = (Path(__file__).resolve().parent / "static" / "invite.html").read_text(encoding="utf-8")
    page = page.replace("__NAME__", _html(info["person"] + (f" · {info['device']}" if info["device"] else "")))
    lang = invite_lang(request.headers.get("accept-language", ""), st.settings.paths.data_dir)
    if lang != "cs":
        # only the texts of this page in the browser's language (JSON is not executed – CSP lets it through)
        from ..translate import translator

        tr = translator(lang, st.settings.paths.data_dir)
        d = {k: v for k in invite_keys() if (v := tr(k)) and v != k}
        page = page.replace('<html lang="cs">', f'<html lang="{lang}">', 1).replace(
            "</head>", '<script type="application/json" id="mtc-i18n">'
            + json.dumps(d, ensure_ascii=False).replace("<", "\\u003c") + "</script>\n</head>", 1)
    return Response(page, media_type="text/html; charset=utf-8", headers=_vpn_headers())


_INVITE_KEYS: list[str] = []


def invite_keys() -> list[str]:
    """Texts of the invitation page (the same rules as tools/i18n.py: HTML text nodes, __("…") in invite.js)."""
    import re
    from html.parser import HTMLParser
    from pathlib import Path

    if _INVITE_KEYS:
        return _INVITE_KEYS
    base = Path(__file__).resolve().parent / "static"
    keys: list[str] = []

    class P(HTMLParser):
        skip = 0

        def handle_starttag(self, tag, attrs):
            self.skip += tag in ("script", "style")
            keys.extend(" ".join(v.split()) for k, v in attrs if k in ("title", "placeholder") and v)

        def handle_endtag(self, tag):
            self.skip -= tag in ("script", "style")

        def handle_data(self, data):
            if not self.skip and re.search(r"[^\W\d_]", data):
                keys.append(" ".join(data.split()))

    P(convert_charrefs=True).feed((base / "invite.html").read_text(encoding="utf-8"))
    keys += [m.group(1) for m in re.finditer(r'__\("((?:[^"\\]|\\.)*)"\)', (base / "invite.js").read_text(encoding="utf-8"))]
    _INVITE_KEYS.extend(dict.fromkeys(k for k in keys if k))
    return _INVITE_KEYS


def invite_lang(header: str, data_dir) -> str:
    """Language of the invitation page by the browser (Accept-Language): the first one the controller knows; otherwise
    English, without the header Czech."""
    from ..translate import I18N_DIR, valid_lang

    out = []
    for i, part in enumerate(str(header or "").split(",")[:20]):
        code, _sep, q = part.strip().partition(";q=")
        try:
            w = float(q) if q else 1.0
        except ValueError:
            w = 0.0
        out.append((-w, i, code.strip().split("-")[0].lower()))
    for _w, _i, code in sorted(out):
        if code == "cs":
            return "cs"
        if valid_lang(code) and code != "template" and any(
                (b / f"{code}.json").exists() for b in [I18N_DIR] + ([Path(data_dir) / "i18n"] if data_dir else [])):
            return code
    return "en" if out and any(c for _w, _i, c in out) else "cs"


def _html(s: str) -> str:
    import html

    return html.escape(s, quote=True)


async def vpn_invite_claim(request: Request) -> Response:
    from .. import vpn

    st = get_state(request)
    try:
        data = json.loads(await request.body() or b"{}")
    except ValueError:
        return json_response({"detail": "neplatný požadavek"}, 400, headers=_vpn_headers())
    try:
        res = await run_in_threadpool(vpn.claim_invite, st.db, st.settings, st.box, request.path_params["token"], data,
                                      client_ip(request))
    except ServiceError as e:
        from ..translate import translator

        lang = invite_lang(request.headers.get("accept-language", ""), st.settings.paths.data_dir)
        return json_response({"detail": translator(lang, st.settings.paths.data_dir)(str(e))}, 400, headers=_vpn_headers())
    return json_response(res, headers=_vpn_headers())


async def vpn_static(request: Request) -> Response:
    from pathlib import Path

    name = request.path_params["name"]
    if name not in _VPN_STATIC:
        return json_response({"detail": "not found"}, 404)
    path = Path(__file__).resolve().parent / "static" / name
    return Response(path.read_bytes(), media_type=_VPN_STATIC[name], headers={"Cache-Control": "no-store"})


def routes() -> list[Route]:
    return [
        Route("/adopt/{token}", adopt_stage1, methods=["GET"]),
        Route("/adopt/{token}/register", adopt_register, methods=["POST"]),
        Route("/enroll/{key}", enroll_stage1, methods=["GET"]),
        Route("/enroll/{key}/register", enroll_register, methods=["POST"]),
        Route("/enroll/{key}/default/{role}", enroll_default, methods=["GET"]),
        Route("/enroll/{key}/prep/{pid:int}", enroll_prep, methods=["GET"]),
        Route("/api/checkin", checkin, methods=["POST"]),
        Route("/api/checkin/ack", ack, methods=["POST"]),
        Route("/api/checkin/bootstrap", bootstrap, methods=["POST"]),
        Route("/api/checkin/pkg/{name}", pkg, methods=["GET"]),
        Route("/vpn/i/{token}", vpn_invite_page, methods=["GET"]),
        Route("/vpn/i/{token}", vpn_invite_claim, methods=["POST"]),
        Route("/vpn/static/{name}", vpn_static, methods=["GET"]),
    ]
