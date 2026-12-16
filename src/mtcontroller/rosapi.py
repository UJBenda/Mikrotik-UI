"""RouterOS v7 REST API client with certificate pinning.

RouterOS devices and the concentrator have their own (self-signed) certificates for www-ssl. Instead of trusting a
CA we verify the exact SHA-256 fingerprint of the certificate:
- concentrator: the fingerprint is in the configuration (tunnel.concentrators[].api_fingerprint),
- device: it reports the fingerprint itself via the authenticated check-in during provisioning.
A connection with another certificate is closed before credentials are sent.

Only stdlib (http.client + ssl), no further dependencies.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import socket
import ssl
from typing import Any
from urllib.parse import quote, urlencode, urlsplit


class RosApiError(Exception):
    def __init__(self, status: int | None, message: str) -> None:
        super().__init__(f"RouterOS API {status}: {message}")
        self.status = status


class PinMismatch(RosApiError):
    pass


def normalize_fp(fp: str) -> str:
    return fp.replace(":", "").strip().lower()


class _PinnedConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, fingerprint: str, timeout: float) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        # We verify neither the chain nor the hostname – we verify the certificate fingerprint directly.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        super().__init__(host, port, context=ctx, timeout=timeout)
        self._fp = normalize_fp(fingerprint)

    def connect(self) -> None:
        super().connect()
        der = self.sock.getpeercert(binary_form=True)
        got = hashlib.sha256(der or b"").hexdigest()
        if not hmac.compare_digest(got, self._fp):
            self.sock.close()
            raise PinMismatch(None, f"otisk certifikátu nesouhlasí: očekáván {self._fp}, server má {got}")


class RosApi:
    def __init__(self, base_url: str, user: str, password: str, fingerprint: str,
                 timeout: float = 10.0) -> None:
        u = urlsplit(base_url)
        if u.scheme != "https" or not u.hostname:
            raise ValueError("base_url musí být https://host[:port]")
        self.host, self.port = u.hostname, u.port or 443
        self.fingerprint = fingerprint
        self.timeout = timeout
        self.user = user
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self._auth = f"Basic {token}"

    _conn: _PinnedConnection | None = None
    connections_opened: int = 0

    def _connection(self) -> _PinnedConnection:
        if self._conn is None:
            self._conn = _PinnedConnection(self.host, self.port, self.fingerprint, self.timeout)
            self.connections_opened += 1
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

    def __enter__(self) -> "RosApi":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def request(self, method: str, path: str, body: Any = None,
                params: dict[str, str] | None = None, read: bool = False) -> Any:
        """One request. The connection is kept open (keep-alive) and reused;
        when it is lost a new one is opened once – always with a new fingerprint check."""
        url = "/rest" + quote(path, safe="/*-._~")
        if params:
            url += "?" + urlencode(params)
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": self._auth, "Accept": "application/json", "Connection": "keep-alive"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        # A write is never repeated after a connection error – the device may have executed it and a second attempt would do it
        # twice (a second record, a second script run). So that a write does not fail only because of a connection the server
        # closed in the meantime, it always goes over a fresh connection; reuse and retry stay for reads only.
        write = method != "GET" and not read      # read=True: a read-only POST (e.g. /console/inspect)
        if write:
            self.close()
        for attempt in (1, 2):
            reused = self._conn is not None
            conn = self._connection()
            conn.timeout = self.timeout
            try:
                conn.request(method, url, body=data, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                if resp.getheader("Connection", "").lower() == "close" or resp.version == 10:
                    self.close()
                break
            except PinMismatch:
                self.close()
                raise
            except (OSError, socket.timeout, http.client.HTTPException) as e:
                self.close()
                # again only if an already opened connection failed (e.g. closed by the server);
                # not after a timeout – the device may still be processing the request
                if attempt == 1 and reused and not write and not isinstance(e, (socket.timeout, TimeoutError)):
                    continue
                raise RosApiError(None, f"{type(e).__name__}: {e}") from e
        if resp.status >= 400:
            msg = raw.decode(errors="replace")[:300]
            try:
                j = json.loads(raw)
                msg = j.get("detail") or j.get("message") or msg
            except ValueError:
                pass
            raise RosApiError(resp.status, msg)
        return json.loads(raw) if raw else None

    def get(self, path: str, **params: str) -> Any:
        return self.request("GET", path, params=params or None)

    def post(self, path: str, body: dict) -> Any:
        """Running a command (POST = any console command)."""
        return self.request("POST", path, body)

    def put(self, path: str, body: dict) -> Any:
        return self.request("PUT", path, body)

    def patch(self, path: str, body: dict) -> Any:
        return self.request("PATCH", path, body)

    def delete(self, path: str) -> Any:
        return self.request("DELETE", path)
