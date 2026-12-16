"""Loading the configuration from config.toml with overrides from the environment.

Order: defaults < config.toml < variables MTC_<SECTION>__<KEY>.
Path to config.toml: $MTC_CONFIG, otherwise /etc/mtcontroller/config.toml.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tomllib
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

from pydantic import BaseModel, Field, field_validator, model_validator

DEFAULT_CONFIG_PATH = Path("/etc/mtcontroller/config.toml")
ENV_PREFIX = "MTC_"
_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def _hostname(v: str) -> str:
    v = v.strip().lower()
    if not _HOST.match(v):
        raise ValueError(f"neplatný hostname: {v!r}")
    return v


class DatabaseConfig(BaseModel):
    # libpq conninfo; over a unix socket and peer authentication (no password over the network)
    dsn: str = "dbname=mtcontroller user=mtc_app host=/run/postgresql"
    migrate_dsn: str = "dbname=mtcontroller user=mtc_owner host=/run/postgresql"
    app_role: str = "mtc_app"


class WebConfig(BaseModel):
    listen_host: str = "127.0.0.1"
    listen_port: int = 8080
    ui_host: str = "localhost"
    checkin_host: str = "localhost"
    session_hours: int = Field(default=8, ge=1, le=24)

    @field_validator("ui_host", "checkin_host")
    @classmethod
    def check_hosts(cls, v: str) -> str:
        return _hostname(v)


class SecurityConfig(BaseModel):
    master_key_file: Path = Path("/etc/mtcontroller/master.key")
    adoption_token_ttl_minutes: int = Field(default=60, ge=5, le=24 * 60)
    # RouterOS fetch: "yes-without-crl" (recommended), "yes", or "no" only for a lab
    device_check_certificate: str = "yes-without-crl"
    # the controller's own CA (local mode / without Let's Encrypt): PEM the device downloads
    # from http://<checkin_host>/mtc-ca.crt and keeps only when the fingerprint matches; empty = public CA
    device_ca_file: Path | None = None
    # modules whose plans must be approved by a user other than the author
    # networks, Wi-Fi and ports of managed devices are deployed right after saving (with automatic revert);
    # a module added here (e.g. "switch", "capsman") then waits for approval by a second admin
    four_eyes_modules: list[str] = Field(default_factory=lambda: ["firewall"])

    @field_validator("device_check_certificate")
    @classmethod
    def _cc(cls, v: str) -> str:
        if v not in {"yes", "yes-without-crl", "no"}:
            raise ValueError("device_check_certificate: yes | yes-without-crl | no")
        return v


class PathsConfig(BaseModel):
    data_dir: Path = Path("/var/lib/mtcontroller")


class ConcentratorConfig(BaseModel):
    name: str
    # hostname SSTP clients connect to (must match the SSTP server certificate)
    connect_host: str
    # the concentrator REST API as seen from the controller, e.g. https://10.10.0.1:8443 (443 belongs to SSTP)
    api_url: str
    api_user: str = "mtc-controller"
    api_password_file: Path
    # SHA-256 fingerprint of the concentrator's www-ssl certificate (pinning), hex without colons
    api_fingerprint: str
    # the gateway to the tunnels in the controller network (for tunnel.manage_routes); default = host from api_url
    route_via: str | None = None

    @field_validator("route_via")
    @classmethod
    def _route_via(cls, v: str | None) -> str | None:
        return str(ipaddress.ip_address(v)) if v else None

    @field_validator("connect_host")
    @classmethod
    def check_connect_host(cls, v: str) -> str:
        return _hostname(v)

    @field_validator("api_url")
    @classmethod
    def _https(cls, v: str) -> str:
        if not v.startswith("https://"):
            raise ValueError("api_url musí být https://")
        return v.rstrip("/")

    @field_validator("api_fingerprint")
    @classmethod
    def _fp(cls, v: str) -> str:
        v = v.replace(":", "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", v):
            raise ValueError("api_fingerprint musí být SHA-256 (64 hex znaků)")
        return v

    def password(self) -> str:
        return self.api_password_file.read_text().strip()


class TunnelConfig(BaseModel):
    # "mikrotik" = remote management via SSTP concentrators; "none" = local mode
    # (controller in the same network, devices managed directly on their LAN address, no tunnels)
    provider: str = "mikrotik"
    pool: str = "10.200.0.0/16"
    tenant_block_prefix: int = 24
    # the controller address management into the tunnels comes from (devices see it as the source)
    controller_ip: str = "10.10.0.10"
    concentrators: list[ConcentratorConfig] = Field(default_factory=list)
    # the worker maintains /32 routes to devices via the concentrator they are
    # connected to (failover between concentrators); needs CAP_NET_ADMIN
    manage_routes: bool = False

    @field_validator("provider")
    @classmethod
    def _provider(cls, v: str) -> str:
        if v not in {"mikrotik", "radius", "none"}:
            raise ValueError("tunnel.provider musí být 'mikrotik', 'radius' nebo 'none' (lokální režim)")
        return v

    @property
    def local(self) -> bool:
        """Local mode: no tunnels, management directly to the address the device reports from."""
        return self.provider == "none"

    @field_validator("pool")
    @classmethod
    def _pool(cls, v: str) -> str:
        net = ipaddress.ip_network(v, strict=True)
        if not net.is_private:
            raise ValueError("tunnel.pool musí být privátní rozsah")
        return str(net)

    @field_validator("controller_ip")
    @classmethod
    def _cip(cls, v: str) -> str:
        return str(ipaddress.ip_address(v))

    @model_validator(mode="after")
    def _controller_outside_pool(self) -> "TunnelConfig":
        if self.local:
            if self.concentrators:
                raise ValueError("lokální režim (tunnel.provider = 'none') nepoužívá koncentrátory")
            if self.manage_routes:
                raise ValueError("lokální režim nemá tunely – tunnel.manage_routes musí být false")
            return self
        if ipaddress.ip_address(self.controller_ip) in ipaddress.ip_network(self.pool):
            raise ValueError("controller_ip nesmí ležet v tunelovém poolu")
        names = [c.name for c in self.concentrators]
        if len(names) != len(set(names)):
            raise ValueError("jména koncentrátorů musí být unikátní")
        return self


class NotifyTarget(BaseModel):
    name: str
    # "nextcloud_talk" (Talk bot), "json" (generic webhook with an HMAC signature), "email", "telegram" (bot)
    # or "slack" (incoming webhook; Mattermost and Rocket.Chat take the same format)
    kind: str = "json"
    # webhook: https://…; email: smtps://user@server:465 or smtp://user@server:587 (STARTTLS mandatory);
    # telegram: optional (default https://api.telegram.org, otherwise a custom Bot API server); slack: not filled in
    url: str = ""
    # webhook: signing secret; email: SMTP password (empty = no login); telegram: bot token;
    # slack: the whole webhook URL (it is a secret itself, so it is not in url)
    secret_file: Path
    # telegram only: chat id (a number, negative for groups) or @channel name; thread_id = topic in a group
    chat_id: str = ""
    thread_id: int | None = None
    min_severity: str = "warning"
    # empty = all tenants; otherwise a list of tenant UUIDs
    tenants: list[str] = Field(default_factory=list)
    # email only
    mail_from: str = ""
    mail_to: list[str] = Field(default_factory=list)
    # message language of this target (dictionary code, e.g. "en"); empty = the controller language (`language`)
    language: str = ""

    @field_validator("language")
    @classmethod
    def _lang(cls, v: str) -> str:
        if v and not re.match(r"^[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$", v):
            raise ValueError("notify.language: kód jazyka, např. en")
        return v

    @field_validator("kind")
    @classmethod
    def _kind(cls, v: str) -> str:
        if v not in {"nextcloud_talk", "json", "email", "telegram", "slack"}:
            raise ValueError("notify.kind: nextcloud_talk | json | email | telegram | slack")
        return v

    @model_validator(mode="after")
    def _email(self) -> "NotifyTarget":
        if self.kind == "email":
            if not self.mail_from or not self.mail_to:
                raise ValueError("notify (email): vyplň mail_from a mail_to")
            for a in [self.mail_from, *self.mail_to]:
                if not re.fullmatch(r"[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+", a):
                    raise ValueError(f"notify (email): neplatná adresa {a!r}")
        return self

    @field_validator("min_severity")
    @classmethod
    def _sev(cls, v: str) -> str:
        if v not in {"info", "warning", "critical"}:
            raise ValueError("notify.min_severity: info | warning | critical")
        return v

    @field_validator("url")
    @classmethod
    def _url(cls, v: str) -> str:
        if v and not v.startswith(("https://", "smtps://", "smtp://")):
            raise ValueError("notify.url musí být https:// (webhook) nebo smtps:// / smtp:// (email)")
        return v

    @model_validator(mode="after")
    def _url_kind(self) -> "NotifyTarget":
        if self.kind == "slack":
            if self.url:
                raise ValueError("notify (slack): adresa webhooku patří do secret_file, url nech prázdné")
            return self
        if self.kind == "telegram":
            if not re.fullmatch(r"-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{3,31}", self.chat_id):
                raise ValueError("notify (telegram): chat_id je číslo konverzace nebo @jméno kanálu")
            if self.url and not self.url.startswith("https://"):
                raise ValueError("notify (telegram): url musí být https://")
            return self
        if not self.url:
            raise ValueError("notify: chybí url")
        is_mail = self.url.startswith(("smtps://", "smtp://"))
        if is_mail != (self.kind == "email"):
            raise ValueError("notify: email potřebuje url smtps:// nebo smtp://, webhooky https://")
        return self

    def secret(self) -> str:
        return self.secret_file.read_text().strip()


class FlowConfig(BaseModel):
    """Receiving NetFlow v9 / IPFIX from gateways (UDP through the tunnel; runs in the mtc-syslog service)."""
    port: int = 2055
    # the address the service listens on; empty = tunnel.controller_ip
    listen: str = ""
    retention_days: int = 30
    # flood safeguard: more datagrams per minute from one device are dropped
    max_packets_per_minute: int = 6000
    # how many distinct rows (client × peer × service) to keep per gateway and hour; the rest goes to "other"
    max_rows_per_hour: int = 500

    @field_validator("port")
    @classmethod
    def _port(cls, v: int) -> int:
        if not 1024 <= v <= 65535:
            raise ValueError("flow.port: 1024–65535 (služba neběží jako root)")
        return v

    @field_validator("retention_days")
    @classmethod
    def _ret(cls, v: int) -> int:
        if not 1 <= v <= 365:
            raise ValueError("flow.retention_days: 1–365")
        return v

    @field_validator("max_rows_per_hour")
    @classmethod
    def _rows(cls, v: int) -> int:
        if not 20 <= v <= 20000:
            raise ValueError("flow.max_rows_per_hour: 20–20000")
        return v


class SyslogConfig(BaseModel):
    """Receiving logs from devices (UDP syslog through the tunnel; service mtc-syslog)."""
    port: int = 5514
    # the address the service listens on; empty = tunnel.controller_ip
    listen: str = ""
    retention_days: int = 14
    # flood safeguard: more lines per minute from one device are dropped (and counted)
    max_lines_per_minute: int = 600
    # optionally forward (UDP syslog) further, e.g. to a SIEM: "host:port"
    forward: str = ""

    @field_validator("port")
    @classmethod
    def _port(cls, v: int) -> int:
        if not 1024 <= v <= 65535:
            raise ValueError("syslog.port: 1024–65535 (služba neběží jako root)")
        return v

    @field_validator("retention_days")
    @classmethod
    def _ret(cls, v: int) -> int:
        if not 1 <= v <= 365:
            raise ValueError("syslog.retention_days: 1–365")
        return v

    @field_validator("forward")
    @classmethod
    def _fwd(cls, v: str) -> str:
        if v and not re.fullmatch(r"[A-Za-z0-9.:\[\]-]+:\d{1,5}", v):
            raise ValueError("syslog.forward: host:port")
        return v


_TZ = re.compile(r"^[A-Za-z_]+(/[A-Za-z0-9_+-]+){0,2}$")
_COUNTRY = re.compile(r"^[A-Za-z][A-Za-z .'-]{1,39}$")


class SiteDefaults(BaseModel):
    """Defaults for sites and the default device configuration (set by the wizard)."""
    timezone: str = "Europe/Prague"
    # country for Wi-Fi regulation – the name as RouterOS knows it (/interface wifi … country=)
    country: str = "Czech Republic"
    ntp: list[str] = Field(default_factory=lambda: ["tik.cesnet.cz", "tak.cesnet.cz"])

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v: str) -> str:
        if not _TZ.match(v):
            raise ValueError("site_defaults.timezone: např. Europe/Prague")
        return v

    @field_validator("country")
    @classmethod
    def _country(cls, v: str) -> str:
        if not _COUNTRY.match(v):
            raise ValueError("site_defaults.country: jméno země pro RouterOS, např. Czech Republic")
        return v

    @field_validator("ntp")
    @classmethod
    def _ntp(cls, v: list[str]) -> list[str]:
        if not 1 <= len(v) <= 4:
            raise ValueError("site_defaults.ntp: 1–4 servery")
        return [_hostname(h) for h in v]


class BackupConfig(BaseModel):
    """Controller backups (DB + configuration + keys), encrypted with the backup password."""
    dir: Path = Path("/var/backups/mtcontroller")
    keep: int = Field(default=14, ge=1, le=365)
    passphrase_file: Path = Path("/etc/mtcontroller/backup.key")


class Settings(BaseModel):
    # language of the texts the controller sends itself (notifications, recovery data): "cs" or a dictionary code
    language: str = "cs"

    @field_validator("language")
    @classmethod
    def _language(cls, v: str) -> str:
        if not re.match(r"^[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$", v):
            raise ValueError("language: kód jazyka, např. cs nebo en")
        return v
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    web: WebConfig = Field(default_factory=WebConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)
    tunnel: TunnelConfig = Field(default_factory=TunnelConfig)
    notify: list[NotifyTarget] = Field(default_factory=list)
    syslog: SyslogConfig = Field(default_factory=SyslogConfig)
    flow: FlowConfig = Field(default_factory=FlowConfig)
    site_defaults: SiteDefaults = Field(default_factory=SiteDefaults)
    backup: BackupConfig = Field(default_factory=BackupConfig)


def _env_overrides(environ: Mapping[str, str]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for key, raw in environ.items():
        if not key.startswith(ENV_PREFIX) or "__" not in key or key == "MTC_CONFIG":
            continue
        section, _, field = key[len(ENV_PREFIX):].partition("__")
        value: Any = raw
        if raw[:1] in "[{":
            value = json.loads(raw)
        out.setdefault(section.lower(), {})[field.lower()] = value
    return out


def load_settings(
    path: Path | None = None, environ: Mapping[str, str] | None = None
) -> Settings:
    environ = os.environ if environ is None else environ
    path = path or Path(environ.get("MTC_CONFIG", DEFAULT_CONFIG_PATH))
    data: dict[str, dict[str, Any]] = {}
    if path.exists():
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    for section, values in _env_overrides(environ).items():
        data.setdefault(section, {}).update(values)
    return Settings.model_validate(data)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()
