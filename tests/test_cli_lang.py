"""Messages of mtc-admin and of the installation scripts in the operator language."""

import subprocess
from pathlib import Path

import pytest

from mtcontroller import cli, doctor

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def fresh_tr(monkeypatch):
    monkeypatch.setattr(cli, "_tr", None)
    for k in ("LC_ALL", "LC_MESSAGES", "LANG"):
        monkeypatch.delenv(k, raising=False)
    yield monkeypatch
    cli._tr = None


def test_without_config_by_locale(fresh_tr, tmp_path):
    fresh_tr.setenv("MTC_CONFIG", str(tmp_path / "missing.toml"))
    fresh_tr.setenv("LANG", "de_DE.UTF-8")
    assert cli.tr("Hesla se neshodují") == "Die Passwörter stimmen nicht überein"
    assert cli.tr("Lokalita Sklad založena: id=7") == "Standort Sklad angelegt: id=7"


def test_without_config_and_locale_english(fresh_tr, tmp_path):
    fresh_tr.setenv("MTC_CONFIG", str(tmp_path / "missing.toml"))
    fresh_tr.setenv("LANG", "C.UTF-8")
    assert cli.tr("Zálohu lze obnovit.") == "The backup can be restored."


def test_config_language_wins(fresh_tr, tmp_path):
    from mtcontroller.config import get_settings
    cfg = tmp_path / "config.toml"
    cfg.write_text('language = "pl"\n')
    fresh_tr.setenv("MTC_CONFIG", str(cfg))
    fresh_tr.setenv("LANG", "de_DE.UTF-8")
    get_settings.cache_clear()
    try:
        assert cli.tr("Všechno v pořádku.") == "Wszystko w porządku."
    finally:
        get_settings.cache_clear()


def test_czech_config_stays_czech(fresh_tr, tmp_path):
    from mtcontroller.config import get_settings
    cfg = tmp_path / "config.toml"
    cfg.write_text("[web]\n")  # without `language` = the default Czech
    fresh_tr.setenv("MTC_CONFIG", str(cfg))
    fresh_tr.setenv("LANG", "en_US.UTF-8")
    get_settings.cache_clear()
    try:
        assert cli.tr("Všechno v pořádku.") == "Všechno v pořádku."
    finally:
        get_settings.cache_clear()


def test_system_exit_translated(fresh_tr, tmp_path):
    fresh_tr.setenv("MTC_CONFIG", str(tmp_path / "missing.toml"))
    fresh_tr.setenv("LANG", "en_US.UTF-8")
    with pytest.raises(SystemExit) as e:
        cli.main(["tls", "letsencrypt"])
    assert e.value.code == "usage: mtc-admin tls letsencrypt EMAIL [--slot admin]"


def test_help_in_language(fresh_tr, tmp_path, capsys):
    fresh_tr.setenv("MTC_CONFIG", str(tmp_path / "missing.toml"))
    fresh_tr.setenv("LANG", "es_ES.UTF-8")
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    assert "Comandos de administración del controlador:" in out and "crea una ubicación" in out


def test_doctor_render_translates():
    checks = [doctor.Check(doctor.OK, "zálohy", "x"), doctor.Check(doctor.FAIL, "a", "b")]
    text = doctor.render(checks, lambda s: {"zálohy": "backups"}.get(s, s))
    assert text.splitlines()[0].split()[1] == "backups"


@pytest.mark.parametrize("lang,cfg,want", [
    ("cs_CZ.UTF-8", None, "CZ"), ("de_DE.UTF-8", None, "EN"), ("", None, "EN"),
    ("en_US.UTF-8", "[web]\n", "CZ"), ("cs_CZ.UTF-8", 'language = "en"\n', "EN"),
    ("en_US.UTF-8", '[notify]\nlanguage = "en"\n', "CZ"),  # a section's language is not the controller's
])
def test_shell_messages(tmp_path, lang, cfg, want):
    if cfg is not None:
        (tmp_path / "config.toml").write_text(cfg)
    r = subprocess.run(["sh", "-c", f'ETC="{tmp_path}"; . "{ROOT}/deploy/common.sh"; mtc_msg CZ EN'],
                       env={"LANG": lang, "PATH": "/usr/bin:/bin"}, capture_output=True, text=True, check=True)
    assert r.stdout.strip() == want
