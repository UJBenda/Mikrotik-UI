"""Translating server texts outside the browser: notifications, installation wizard, recovery details."""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from mtcontroller import firstrun, notify, translate
from mtcontroller.config import NotifyTarget, Settings

ROOT = Path(__file__).resolve().parent.parent
LOCAL = {"mode": "local", "controller_ip": "192.168.88.5", "ui_host": "192.168.88.5", "checkin_host": "192.168.88.5",
         "admin_nets": ["192.168.88.0/24"]}
SAMPLES = ["skupina neexistuje", "skupina „Tiskárny“ už existuje", "převzetí nelze: lokalita nemá záměr",
           "neplatná MAC; skupina neexistuje", "Skupina neexistuje", "AP-1: v pásmu 5 GHz by bylo 9 SSID – nejvýš 8",
           "SW-Velín", "nová VLAN 30 (Kamery)", "na zařízení se něco stalo a nikdo neví co",
           "uplink (MAC brány v tabulce bridge)", "FTP je zapnuté a dostupné odkudkoli – nešifrovaný provoz",
           "gw: vytížení CPU 97 %", "zařízení není online; plán neexistuje"]


def test_translator_basics():
    t = translate.translator("en")
    assert t("skupina neexistuje") == "the group does not exist"
    assert t("převzetí nelze: lokalita nemá záměr") == "takeover not possible: the site has no intent"
    assert t("nová VLAN 30 (Kamery)") == "new VLAN 30 (Kamery)"          # a name from the user stays
    assert t("SW-Velín") == "SW-Velín"
    assert t("řádek jedna\nskupina neexistuje\n") == "řádek jedna\nthe group does not exist\n"
    # Czech and an invalid code = unchanged; a language without a dictionary = English (same as in the browser)
    for lang in ("cs", "", None, "../en", "EN"):
        assert translate.translator(lang)("skupina neexistuje") == "skupina neexistuje", lang
    assert translate.translator("xx")("skupina neexistuje") == "the group does not exist"


def test_same_result_as_browser():
    """The server (translate.py) and the browser (trServer in app.js) must translate the same way."""
    node = shutil.which("node")
    if not node:
        pytest.skip("node není k dispozici")
    js = """
const fs = require("fs"), vm = require("vm");
const src = fs.readFileSync(process.argv[1], "utf8");
const dict = JSON.parse(fs.readFileSync(process.argv[2], "utf8")).strings;
const ctx = vm.createContext({ window: { MTC_DICT: dict } });
vm.runInContext(src.slice(0, src.indexOf("\\nlet csrf")) + "\\n;globalThis.__tr = trServer;", ctx);
console.log(JSON.stringify(JSON.parse(process.argv[3]).map((s) => ctx.__tr(s))));
"""
    r = subprocess.run([node, "-e", js, str(ROOT / "src/mtcontroller/web/static/app.js"),
                        str(ROOT / "src/mtcontroller/i18n/en.json"), json.dumps(SAMPLES)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    t = translate.translator("en")
    assert [t(s) for s in SAMPLES] == json.loads(r.stdout)


def test_partial_language_falls_back_to_english(tmp_path):
    d = tmp_path / "i18n"
    d.mkdir()
    (d / "qq.json").write_text(json.dumps({"language": "Test", "code": "qq", "strings": {"skupina neexistuje": "QQ1", "x": ""}}))
    got = translate.load_dict("qq", tmp_path)
    assert got["strings"]["skupina neexistuje"] == "QQ1" and got["strings"]["Uložit"] == "Save" and got["fallback"] > 100
    t = translate.translator("qq", tmp_path)
    assert t("skupina neexistuje") == "QQ1" and t("plán neexistuje") == "the plan does not exist"
    langs = {x["code"]: x for x in translate.languages(tmp_path)}
    assert langs["cs"]["language"] == "Čeština" and langs["en"]["done"] == 100 and langs["qq"]["done"] == 0
    assert translate.load_dict("template") is None and translate.load_dict("cs") is None


def test_packaged_dictionaries_are_consistent():
    """Every shipped dictionary: only known keys, the same placeholders, the installation wizard fully translated."""
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    import i18n

    keys, setup = set(i18n.source_keys()), i18n.setup_keys()
    ph = lambda s: sorted(set(__import__("re").findall(r"\{\d+\}", s)))  # noqa: E731
    for f in sorted(translate.I18N_DIR.glob("*.json")):
        if f.stem == "template":
            continue
        d = json.loads(f.read_text(encoding="utf-8"))
        assert d["code"] == f.stem and d["language"], f.name
        s = {k: v for k, v in d["strings"].items() if v}
        assert [k for k in s if k not in keys] == [], f.name
        assert [k for k in s if ph(k) != ph(s[k])] == [], f.name
        assert [k for k in s if (k[:1] == " ") != (s[k][:1] == " ") or (k[-1:] == " ") != (s[k][-1:] == " ")] == [], f.name
        assert [k for k in setup if k not in s] == [], f"{f.name}: průvodce instalací není přeložený celý"


def test_recovery_kit_and_config_in_wizard_language():
    plan = firstrun.SetupPlan.model_validate(LOCAL | {"language": "en"})
    cfg = firstrun.render_config(plan)
    assert 'language = "en"' in cfg and cfg.index("language =") < cfg.index("[web]")
    assert "# local mode: devices are managed directly in the LAN" in cfg and "lokální režim" not in cfg
    s = Settings.model_validate(__import__("tomllib").loads(cfg))
    assert s.language == "en"
    cz = firstrun.render_config(firstrun.SetupPlan.model_validate(LOCAL))
    assert 'language = "cs"' in cz and "# lokální režim" in cz
    k = firstrun.kit(plan, "heslo-zaloh-123", "a@b.cz") | {"warning": "soubor zálohy nebyl nahrán"}
    text = firstrun.kit_text(k, translate.translator("en"))
    assert "recovery details" in text and "BACKUP PASSWORD" in text and "heslo-zaloh-123" in text
    assert "WARNING: the backup file was not uploaded" in text
    assert not __import__("re").search(r"[áčďéěíňóřšťúůýž]", text), text
    assert "záchranné údaje" in firstrun.kit_text(k)
    with pytest.raises(ValueError):
        firstrun.SetupPlan.model_validate(LOCAL | {"language": "../x"})
    with pytest.raises(ValueError):
        Settings.model_validate({"language": "English!"})


def _target(kind="json", secret="tajne", **kw):
    tmp = Path(tempfile.mkdtemp())
    (tmp / "s").write_text(secret)
    base = {"json": {"url": "https://hook.test/x"}, "email": {"url": "smtps://mail.test", "mail_from": "a@b.cz", "mail_to": ["c@d.cz"]},
            "telegram": {"chat_id": "-100123"}, "slack": {}}
    return NotifyTarget(name="t", kind=kind, secret_file=tmp / "s", **{**base[kind], **kw})


TOKEN = "123456789:AAH_abcdefghijklmnopqrstuvwxyz012345"
HOOK = "https://hooks.slack.com/services/T000/B000/tajnytoken"


def test_telegram_and_slack_targets():
    import io
    import urllib.error

    alert = {"id": 5, "tenant_id": "x", "severity": "critical", "kind": "offline", "message": "sw <kravin> & spol: offline"}
    sent = []
    post = lambda url, body, headers: sent.append((url, json.loads(body), headers))  # noqa: E731
    # Telegram: token in the URL, chat and topic in the body, plain text without formatting
    tg = _target("telegram", TOKEN, thread_id=12)
    notify.send(tg, alert, False, post=post)
    url, body, headers = sent.pop()
    assert url == f"https://api.telegram.org/bot{TOKEN}/sendMessage" and headers == {}
    assert body == {"chat_id": "-100123", "text": "🔴 sw <kravin> & spol: offline", "disable_web_page_preview": True, "message_thread_id": 12}
    notify.send(_target("telegram", TOKEN, url="https://tg.example.cz/", chat_id="@dohled"), alert, True, post=post, t=translate.translator("en"))
    url, body, _ = sent.pop()
    assert url.startswith("https://tg.example.cz/bot") and body["chat_id"] == "@dohled" and body["text"].startswith("✅ Resolved: ")
    long = dict(alert, message="x" * 5000)
    notify.send(tg, long, False, post=post)
    assert len(sent.pop()[1]["text"]) == notify.TELEGRAM_MAX
    # Slack: the webhook URL is a secret, the characters & < > as entities
    notify.send(_target("slack", HOOK), alert, False, post=post)
    url, body, _ = sent.pop()
    assert url == HOOK and body == {"text": "🔴 sw &lt;kravin&gt; &amp; spol: offline"}
    # service error: the message has the status and description, never the token or the webhook URL
    def fail(url, body, headers):
        raise urllib.error.HTTPError(url, 400, "Bad Request", {}, io.BytesIO(b'{"ok":false,"description":"Bad Request: chat not found"}'))
    for target, secret in ((tg, TOKEN), (_target("slack", HOOK), "tajnytoken")):
        with pytest.raises(RuntimeError) as e:
            notify.send(target, alert, False, post=fail)
        assert "HTTP 400" in str(e.value) and secret not in str(e.value) and e.value.__cause__ is None
    with pytest.raises(RuntimeError) as e:
        notify.send(tg, alert, False, post=lambda *a: (_ for _ in ()).throw(OSError(f"nelze {TOKEN}")))
    assert TOKEN not in str(e.value)
    # a wrongly filled secret is recognized before sending
    with pytest.raises(RuntimeError, match="token bota"):
        notify.send(_target("telegram", "neco"), alert, False, post=post)
    with pytest.raises(RuntimeError, match="adresu webhooku"):
        notify.send(_target("slack", "http://hooks.slack.com/x"), alert, False, post=post)
    assert sent == []
    # configuration: telegram needs chat_id, slack must not have a url, the others need a url
    for kind, kw in (("telegram", {"chat_id": ""}), ("telegram", {"chat_id": "abc"}), ("telegram", {"url": "smtp://x"}),
                     ("slack", {"url": HOOK}), ("json", {"url": ""})):
        with pytest.raises(ValueError):
            _target(kind, **kw)


def test_notifications_in_configured_language():
    alert = {"id": 5, "tenant_id": "x", "severity": "critical", "kind": "device_offline", "message": "gw: vytížení CPU 97 %"}
    settings = Settings.model_validate({"language": "en"})
    # e-mail: subject and body in English
    t = _target("email")
    m = notify.email_message(t, alert, False, notify._lang(settings, t))
    assert m["Subject"] == "[MTC] CRITICAL: gw: CPU load 97 %"
    body = m.get_content()
    assert "gw: CPU load 97 %" in body and "Type: device_offline" in body and "Severity: critical" in body
    assert notify.email_message(t, alert, True, notify._lang(settings, t))["Subject"].startswith("[MTC] Resolved: ")
    # webhook: text and alert.message translated, codes unchanged; the signature matches the sent body
    sent = []
    w = _target("json")
    notify.send(w, alert, False, post=lambda url, body, headers: sent.append((body, headers)), t=notify._lang(settings, w))
    j = json.loads(sent[0][0])
    assert j["text"].endswith("gw: CPU load 97 %") and j["alert"]["message"] == "gw: CPU load 97 %" and j["alert"]["kind"] == "device_offline"
    import hashlib
    import hmac
    assert sent[0][1]["X-MTC-Signature"] == "sha256=" + hmac.new(b"tajne", sent[0][0], hashlib.sha256).hexdigest()
    # the target language takes precedence over the controller language; the default is Czech
    cz = _target("email", language="cs")
    assert notify.email_message(cz, alert, False, notify._lang(settings, cz))["Subject"] == "[MTC] KRITICKÉ: gw: vytížení CPU 97 %"
    en = _target("email", language="en")
    assert "CRITICAL" in notify.email_message(en, alert, False, notify._lang(Settings(), en))["Subject"]
    assert "KRITICKÉ" in notify.email_message(t, alert, False, notify._lang(Settings(), t))["Subject"]
    with pytest.raises(ValueError):
        _target("json", language="English")
