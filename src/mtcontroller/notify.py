"""Alert notifications: generic JSON webhook and the Nextcloud Talk bot.

Nextcloud Talk (bot API, Nextcloud 27+): POST
https://<cloud>/ocs/v2.php/apps/spreed/api/v1/bot/<conversation token>/message
with the headers X-Nextcloud-Talk-Bot-Random and X-Nextcloud-Talk-Bot-Signature (HMAC-SHA256 with the bot secret
over random + message text). The bot is registered in Nextcloud with `occ talk:bot:install` and enabled in the
conversation.

JSON webhook: body = the alert in JSON, header X-MTC-Signature: sha256=<HMAC of the body>.
Telegram: a bot via the Bot API (sendMessage, plain text); the bot token is in secret_file, the chat in chat_id.
Slack: incoming webhook {"text": …}; the whole webhook URL is a secret in secret_file (Mattermost and Rocket.Chat
take the same format). For both the secret is part of the URL, so the URL is never logged.

Message language: the target's `language`, otherwise the controller's `language` (config.toml). Alert texts are
created in Czech and translated only here (translate.py); in the webhook `text` and `alert.message` are
translated, `alert.kind` and `alert.severity` are language-independent codes.

E-mail: smtps:// (TLS) or smtp:// with mandatory STARTTLS, password in secret_file.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import smtplib
import ssl
import urllib.error
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from urllib.parse import unquote, urlsplit

from .config import NotifyTarget, Settings
from .db import Database, operator_scope
from .translate import _T, translator

log = logging.getLogger("mtc.notify")

# waiting for correlation (incidents.DEFAULTS["wait_s"]) and reminding of an ongoing incident from the site settings
_WAIT = """(CASE WHEN COALESCE((s.incident_conf->>'merge')::boolean, true)
                 THEN COALESCE((s.incident_conf->>'wait_s')::int, 90) ELSE 0 END)"""
_REMIND = "COALESCE((s.incident_conf->>'remind_h')::int, 0)"

_SEV = {"info": 0, "warning": 1, "critical": 2}
MAX_ATTEMPTS = 5
_ICON = {"info": "ℹ️", "warning": "⚠️", "critical": "🔴"}


def _post(url: str, body: bytes, headers: dict[str, str], timeout: float = 10.0) -> int:
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", **headers})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # noqa: S310 (URL from the configuration)
        return r.status


TELEGRAM_API = "https://api.telegram.org"
TELEGRAM_MAX = 4000            # Telegram takes at most 4096 characters per message
_TG_TOKEN = re.compile(r"\d{3,20}:[A-Za-z0-9_-]{20,80}")


def _secret_post(post, url: str, body: bytes, what: str) -> None:
    """Sending to a URL that itself contains a secret (bot token, Slack webhook): an error is reported without the URL,
    only with the status and a short description from the service, so the secret does not get into the log."""
    try:
        post(url, body, {})
    except urllib.error.HTTPError as e:
        try:
            detail = e.read(300).decode("utf-8", "replace")
        except Exception:  # the response body is not available
            detail = ""
        try:
            detail = str(json.loads(detail).get("description") or detail)
        except (ValueError, AttributeError):
            pass
        raise RuntimeError(f"{what}: HTTP {e.code} {detail[:200]}".strip()) from None
    except Exception as e:
        raise RuntimeError(f"{what}: {type(e).__name__}") from None


def _slack_escape(text: str) -> str:
    """Slack interprets &, < and > in the text (links, mentions) – they must be written as entities."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _same(s: str) -> str:
    return s


def format_text(alert: dict, resolved: bool, t=_same) -> str:
    if resolved:
        return f"✅ {t('Vyřešeno')}: {t(alert['message'])}"
    return f"{_ICON.get(alert['severity'], '')} {t(alert['message'])}"


def _smtp_send(target: NotifyTarget, msg: EmailMessage) -> None:
    """smtps:// = TLS from the start, smtp:// = mandatory STARTTLS (without encryption it is not sent)."""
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
    if target.kind == "telegram":
        token = target.secret()
        if not _TG_TOKEN.fullmatch(token):
            raise RuntimeError("telegram: secret_file neobsahuje token bota (tvar 123456:ABC…)")
        text = format_text(alert, resolved, t)
        msg: dict = {"chat_id": target.chat_id, "text": text if len(text) <= TELEGRAM_MAX else text[:TELEGRAM_MAX - 1] + "…",
                     "disable_web_page_preview": True}
        if target.thread_id is not None:
            msg["message_thread_id"] = target.thread_id
        _secret_post(post, f"{(target.url or TELEGRAM_API).rstrip('/')}/bot{token}/sendMessage",
                     json.dumps(msg, ensure_ascii=False).encode(), "telegram")
        return
    if target.kind == "slack":
        hook = target.secret()
        if not hook.startswith("https://") or any(c.isspace() for c in hook):
            raise RuntimeError("slack: secret_file neobsahuje adresu webhooku (https://hooks.slack.com/services/…)")
        _secret_post(post, hook, json.dumps({"text": _slack_escape(format_text(alert, resolved, t))},
                                            ensure_ascii=False).encode(), "slack")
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
    """Translation function for the target: its language, otherwise the controller's language."""
    return translator(target.language or settings.language, settings.paths.data_dir)


def all_targets(db: Database, settings: Settings, box=None) -> list[NotifyTarget]:
    """Targets from config.toml and enabled targets from the administration (those only with the `box` key to decrypt secrets)."""
    from . import notifytargets

    return [*settings.notify, *notifytargets.stored(db, box)]


def _targets_for(targets: list[NotifyTarget], alert: dict) -> list[NotifyTarget]:
    return [t for t in targets
            if _SEV[alert["severity"]] >= _SEV[t.min_severity]
            and (not t.tenants or str(alert["tenant_id"]) in t.tenants)]


def _send_all(db: Database, settings: Settings, targets: list[NotifyTarget], a: dict, resolved: bool, post, smtp, what: str) -> tuple[bool, int]:
    """Sends to all targets the alert concerns. Returns (all fine, number of targets)."""
    from . import notifytargets

    mine = _targets_for(targets, a)
    ok = True
    for t in mine:
        try:
            send(t, a, resolved, post, smtp, _lang(settings, t))
            notifytargets.mark(db, t, None)
        except Exception as e:  # network, 4xx/5xx
            ok = False
            notifytargets.mark(db, t, str(e) if isinstance(e, RuntimeError) else type(e).__name__)
            log.warning("notifikace %s přes %s selhala: %s", what, t.name, e)
    return ok, len(mine)


def deliver(db: Database, settings: Settings, post=_post, smtp=_smtp_send, box=None) -> int:
    """Sends pending notifications (opening and closing). Returns the number sent.

    A muted alert (alertmute) is not sent and takes no place in the queue; when it is still ongoing after the mute
    ends, it is sent."""
    every = all_targets(db, settings, box)
    if not every:
        return 0
    from . import alertmute, maintenance

    with operator_scope(db) as tx:
        quiet = maintenance.quiet_sites(tx)
        pending = tx.fetchall(
            f"""SELECT a.id, a.tenant_id, a.device_id, a.kind, a.subject, a.severity::text AS severity,
                       a.message, a.opened_at, a.resolved_at, a.notified_open, a.notified_close, d.site_id
                FROM alert a LEFT JOIN device d ON d.id = a.device_id LEFT JOIN site s ON s.id = d.site_id
                WHERE a.notify_attempts < {MAX_ATTEMPTS}
                  AND ((NOT a.notified_open AND a.resolved_at IS NULL AND NOT {alertmute.IS_MUTED}
                        AND (a.kind <> 'offline' OR a.opened_at <= now() - make_interval(secs => {_WAIT})))
                       OR (a.notified_open AND NOT a.notified_close AND a.resolved_at IS NOT NULL))
                ORDER BY a.id LIMIT 50""")
        # incidents: one message at the start (after waiting for correlation) and one at the end; a short outage
        # that ended before it could be reported is not sent at all
        tx.execute("""UPDATE incident SET notified_open = true, notified_close = true
                      WHERE NOT notified_open AND resolved_at IS NOT NULL""")
        inc = tx.fetchall(
            f"""SELECT i.id, i.tenant_id, i.site_id, i.root_device_id AS device_id, i.severity::text AS severity, i.title,
                       i.message, i.resolution, i.opened_at, i.resolved_at, s.name AS site,
                       (i.notified_open AND i.resolved_at IS NULL) AS remind
                FROM incident i JOIN site s ON s.id = i.site_id
                WHERE i.notify_attempts < {MAX_ATTEMPTS}
                  AND ((NOT i.notified_open AND i.resolved_at IS NULL
                        AND i.opened_at <= now() - make_interval(secs => {_WAIT})
                        AND NOT EXISTS (SELECT 1 FROM alert a WHERE a.incident_id = i.id AND a.incident_role = 'root'
                                        AND {alertmute.IS_MUTED}))
                       OR (i.notified_open AND NOT i.notified_close AND i.resolved_at IS NOT NULL)
                       OR (i.notified_open AND i.resolved_at IS NULL AND {_REMIND} > 0
                           AND COALESCE(i.reminded_at, i.opened_at) <= now() - make_interval(hours => {_REMIND})))
                ORDER BY i.id LIMIT 20""")
    sent = 0
    for a in pending:
        resolved = a["resolved_at"] is not None
        if not resolved and a["site_id"] is not None and str(a["site_id"]) in quiet:
            # site maintenance window: a new alert is not sent yet (after the window ends it is, if still ongoing)
            continue
        ok, targets = _send_all(db, settings, every, a, resolved, post, smtp, str(a["id"]))
        with operator_scope(db) as tx:
            if ok:
                col = "notified_close" if resolved else "notified_open"
                tx.execute(f"UPDATE alert SET {col} = true WHERE id = %(i)s", {"i": a["id"]})
                sent += 1 if targets else 0
            else:
                tx.execute("UPDATE alert SET notify_attempts = notify_attempts + 1 WHERE id = %(i)s", {"i": a["id"]})
    for i in inc:
        resolved = i["resolved_at"] is not None
        if not resolved and str(i["site_id"]) in quiet:
            continue
        if resolved:
            text = "\n".join([f"{i['site']}: {i['title']} – vyřešeno", i["resolution"]])
        elif i["remind"]:
            text = "\n".join([f"{i['site']}: stále trvá – {i['title']}", i["message"]])
        else:
            text = "\n".join([f"{i['site']}: {i['title']}", i["message"]])
        a = {"id": f"incident-{i['id']}", "tenant_id": i["tenant_id"], "device_id": i["device_id"], "kind": "incident",
             "severity": i["severity"], "message": text, "opened_at": i["opened_at"], "resolved_at": i["resolved_at"]}
        ok, targets = _send_all(db, settings, every, a, resolved, post, smtp, f"incidentu {i['id']}")
        with operator_scope(db) as tx:
            if not ok:
                tx.execute("UPDATE incident SET notify_attempts = notify_attempts + 1 WHERE id = %(i)s", {"i": i["id"]})
            elif i["remind"]:
                tx.execute("UPDATE incident SET reminded_at = now() WHERE id = %(i)s", {"i": i["id"]})
            else:
                col = "notified_close" if resolved else "notified_open"
                tx.execute(f"UPDATE incident SET {col} = true WHERE id = %(i)s", {"i": i["id"]})
            sent += 1 if targets and ok else 0
    return sent


def test_message(settings: Settings, name: str) -> None:
    """Test message (mtc-admin notify-test NAME)."""
    t = next((x for x in settings.notify if x.name == name), None)
    if not t:
        raise ValueError(f"cíl notifikací {name!r} není v konfiguraci")
    send(t, {"id": 0, "tenant_id": "", "severity": "info", "message": "MikroTik Controller: zkušební notifikace"},
         False, t=_lang(settings, t))
