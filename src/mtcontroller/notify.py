"""Notifikace alertů: obecný JSON webhook a bot Nextcloud Talk.

Nextcloud Talk (bot API, Nextcloud 27+): POST
  https://<cloud>/ocs/v2.php/apps/spreed/api/v1/bot/<token konverzace>/message
s hlavičkami X-Nextcloud-Talk-Bot-Random a X-Nextcloud-Talk-Bot-Signature
(HMAC-SHA256 tajemstvím bota nad random + text zprávy). Bot se v Nextcloudu
registruje příkazem `occ talk:bot:install` a povolí v konverzaci.

JSON webhook: tělo = alert v JSON, hlavička X-MTC-Signature: sha256=<HMAC těla>.

Jazyk zpráv: `language` cíle, jinak `language` controlleru (config.toml). Texty alertů vznikají česky
a překládají se až tady (translate.py); ve webhooku je `text` a `alert.message` přeložené, `alert.kind`
a `alert.severity` jsou kódy nezávislé na jazyce.

E-mail: smtps:// (TLS) nebo smtp:// s povinným STARTTLS, heslo v secret_file.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import smtplib
import ssl
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from urllib.parse import unquote, urlsplit

from .config import NotifyTarget, Settings
from .db import Database, operator_scope
from .translate import _T, translator

log = logging.getLogger("mtc.notify")

_SEV = {"info": 0, "warning": 1, "critical": 2}
MAX_ATTEMPTS = 5
_ICON = {"info": "ℹ️", "warning": "⚠️", "critical": "🔴"}


def _post(url: str, body: bytes, headers: dict[str, str], timeout: float = 10.0) -> int:
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", **headers})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # noqa: S310 (URL z konfigurace)
        return r.status


def _same(s: str) -> str:
    return s


def format_text(alert: dict, resolved: bool, t=_same) -> str:
    if resolved:
        return f"✅ {t('Vyřešeno')}: {t(alert['message'])}"
    return f"{_ICON.get(alert['severity'], '')} {t(alert['message'])}"


def _smtp_send(target: NotifyTarget, msg: EmailMessage) -> None:
    """smtps:// = TLS od začátku, smtp:// = povinný STARTTLS (bez šifrování se neodešle)."""
    u = urlsplit(target.url)
    ctx = ssl.create_default_context()
    password = target.secret()
    if u.scheme == "smtps":
        conn = smtplib.SMTP_SSL(u.hostname, u.port or 465, context=ctx, timeout=20)
    else:
        conn = smtplib.SMTP(u.hostname, u.port or 587, timeout=20)
        conn.ehlo()
        conn.starttls(context=ctx)
        conn.ehlo()
    with conn:
        if u.username:
            conn.login(unquote(u.username), password)
        conn.send_message(msg)


def email_message(target: NotifyTarget, alert: dict, resolved: bool, t=_same) -> EmailMessage:
    sev = {"critical": t("KRITICKÉ"), "warning": t("varování"), "info": "info"}.get(alert.get("severity"), "")
    first = t(str(alert.get("message", ""))).splitlines()[0][:120] if alert.get("message") else ""
    msg = EmailMessage()
    msg["Subject"] = f"[MTC] {t('Vyřešeno') if resolved else sev}: {first}"
    msg["From"] = target.mail_from
    msg["To"] = ", ".join(target.mail_to)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=target.mail_from.split("@")[-1])
    lines = [format_text(alert, resolved, t), ""]
    for k, label in (("kind", t(_T("Typ"))), ("severity", t("Závažnost")), ("opened_at", t("Otevřeno")),
                     ("resolved_at", t("Vyřešeno")), ("device_id", t("Zařízení")), ("tenant_id", "Tenant")):
        if alert.get(k):
            lines.append(f"{label}: {alert[k]}")
    msg.set_content("\n".join(lines))
    return msg


def send(target: NotifyTarget, alert: dict, resolved: bool, post=_post, smtp=_smtp_send, t=_same) -> None:
    if target.kind == "email":
        smtp(target, email_message(target, alert, resolved, t))
        return
    secret = target.secret().encode()
    if target.kind == "nextcloud_talk":
        text = format_text(alert, resolved, t)
        rnd = secrets.token_hex(32)
        sig = hmac.new(secret, (rnd + text).encode(), hashlib.sha256).hexdigest()
        body = json.dumps({"message": text, "referenceId": hashlib.sha256(
            f"mtc-{alert['id']}-{resolved}".encode()).hexdigest()}).encode()
        post(target.url, body, {"OCS-APIRequest": "true", "X-Nextcloud-Talk-Bot-Random": rnd,
                                "X-Nextcloud-Talk-Bot-Signature": sig})
    else:
        shown = {**alert, "message": t(str(alert.get("message", "")))}
        body = json.dumps({"alert": shown, "resolved": resolved, "text": format_text(alert, resolved, t)},
                          default=str, ensure_ascii=False).encode()
        sig = hmac.new(secret, body, hashlib.sha256).hexdigest()
        post(target.url, body, {"X-MTC-Signature": f"sha256={sig}"})


def _lang(settings: Settings, target: NotifyTarget):
    """Překladová funkce pro cíl: jeho jazyk, jinak jazyk controlleru."""
    return translator(target.language or settings.language, settings.paths.data_dir)


def _targets_for(settings: Settings, alert: dict) -> list[NotifyTarget]:
    return [t for t in settings.notify
            if _SEV[alert["severity"]] >= _SEV[t.min_severity]
            and (not t.tenants or str(alert["tenant_id"]) in t.tenants)]


def deliver(db: Database, settings: Settings, post=_post, smtp=_smtp_send) -> int:
    """Pošle čekající notifikace (otevření i uzavření). Vrací počet odeslaných.

    Ztlumené upozornění (alertmute) se neposílá a nezabírá místo ve frontě; když po skončení ztlumení
    ještě trvá, odešle se."""
    if not settings.notify:
        return 0
    from . import alertmute, maintenance

    with operator_scope(db) as tx:
        quiet = maintenance.quiet_sites(tx)
        pending = tx.fetchall(
            f"""SELECT a.id, a.tenant_id, a.device_id, a.kind, a.subject, a.severity::text AS severity,
                       a.message, a.opened_at, a.resolved_at, a.notified_open, a.notified_close, d.site_id
                FROM alert a LEFT JOIN device d ON d.id = a.device_id
                WHERE a.notify_attempts < {MAX_ATTEMPTS}
                  AND ((NOT a.notified_open AND a.resolved_at IS NULL AND NOT {alertmute.IS_MUTED})
                       OR (a.notified_open AND NOT a.notified_close AND a.resolved_at IS NOT NULL))
                ORDER BY a.id LIMIT 50""")
    sent = 0
    for a in pending:
        resolved = a["resolved_at"] is not None
        if not resolved and a["site_id"] is not None and str(a["site_id"]) in quiet:
            # servisní okno lokality: nový alert se zatím neposílá (po skončení okna ano, pokud trvá)
            continue
        targets = _targets_for(settings, a)
        ok = True
        for t in targets:
            try:
                send(t, a, resolved, post, smtp, _lang(settings, t))
            except Exception as e:  # síť, 4xx/5xx
                ok = False
                log.warning("notifikace %s přes %s selhala: %s", a["id"], t.name, e)
        with operator_scope(db) as tx:
            if ok:
                col = "notified_close" if resolved else "notified_open"
                tx.execute(f"UPDATE alert SET {col} = true WHERE id = %(i)s", {"i": a["id"]})
                sent += 1 if targets else 0
            else:
                tx.execute("UPDATE alert SET notify_attempts = notify_attempts + 1 WHERE id = %(i)s", {"i": a["id"]})
    return sent


def test_message(settings: Settings, name: str) -> None:
    """Zkušební zpráva (mtc-admin notify-test NAME)."""
    t = next((x for x in settings.notify if x.name == name), None)
    if not t:
        raise ValueError(f"cíl notifikací {name!r} není v konfiguraci")
    send(t, {"id": 0, "tenant_id": "", "severity": "info", "message": "MikroTik Controller: zkušební notifikace"},
         False, t=_lang(settings, t))
