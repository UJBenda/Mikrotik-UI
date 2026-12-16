"""Cloud backups (Nextcloud, Google Drive, OneDrive) against imitated APIs, backup schedule
and monitoring (operator alerts)."""

import base64
import datetime as dt
import json
import os
import re
import tempfile
import time
import urllib.parse
from pathlib import Path

from helpers import drop_db

from mtcontroller import backupplan, cloudbackup, sysalerts
from mtcontroller.cloudbackup import Resp
from mtcontroller.db import operator_scope
from mtcontroller.services import ServiceError

KB256, KB320 = 256 * 1024, 320 * 1024


def _q(url):
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))


class FakeNextcloud:
    def __init__(self, user="mtc", password="app-pass-1234"):
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.base = "https://cloud.test/remote.php/dav"
        self.dirs = {f"/files/{user}"}
        self.files: dict[str, bytes] = {}
        self.uploads: dict[str, dict] = {}
        self.calls = []

    def __call__(self, method, url, headers=None, body=None, timeout=None):
        headers = headers or {}
        self.calls.append((method, url))
        if headers.get("Authorization") != self.auth:
            return Resp(401, {}, b"")
        path = urllib.parse.unquote(url[len(self.base):])
        if method == "MKCOL":
            if path.startswith("/uploads/"):
                self.uploads[path] = {}
                return Resp(201, {}, b"")
            if path in self.dirs:
                return Resp(405, {}, b"")
            assert path.rsplit("/", 1)[0] in self.dirs, "rodič musí existovat"
            self.dirs.add(path)
            return Resp(201, {}, b"")
        if method == "PUT":
            up = path.rsplit("/", 1)
            if up[0] in self.uploads:
                assert headers.get("Destination", "").startswith(self.base)
                self.uploads[up[0]][int(up[1])] = body
                return Resp(201, {}, b"")
            assert path.rsplit("/", 1)[0] in self.dirs
            self.files[path] = body
            return Resp(201, {}, b"")
        if method == "MOVE":
            up = path.rsplit("/", 1)[0]
            dest = urllib.parse.unquote(headers["Destination"][len(self.base):])
            parts = self.uploads.pop(up)
            self.files[dest] = b"".join(parts[k] for k in sorted(parts))
            assert int(headers["OC-Total-Length"]) == len(self.files[dest])
            return Resp(201, {}, b"")
        if method == "PROPFIND":
            items = [p for p in self.files if p.rsplit("/", 1)[0] == path]
            xml = '<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">' + "".join(
                f"<d:response><d:href>/remote.php/dav{urllib.parse.quote(p)}</d:href><d:propstat><d:prop>"
                f"<d:getcontentlength>{len(self.files[p])}</d:getcontentlength></d:prop></d:propstat></d:response>"
                for p in items) + "</d:multistatus>"
            return Resp(207, {}, xml.encode())
        if method == "DELETE":
            self.files.pop(path, None)
            self.uploads.pop(path, None)
            return Resp(204, {}, b"")
        return Resp(400, {}, b"")


class FakeGoogle:
    def __init__(self):
        self.files: dict[str, dict] = {}
        self.sessions: dict[str, dict] = {}
        self.polls = 0
        self.refresh = "rt-google"
        self.n = 0

    def _id(self):
        self.n += 1
        return f"g{self.n}"

    def __call__(self, method, url, headers=None, body=None, timeout=None):
        headers = headers or {}
        U = cloudbackup.URLS
        if url == U["google_device"]:
            f = dict(urllib.parse.parse_qsl(body.decode()))
            assert f["scope"] == cloudbackup.GOOGLE_SCOPE
            return Resp(200, {}, json.dumps({"device_code": "DEV-G", "user_code": "ABCD-EFGH",
                                             "verification_url": "https://www.google.com/device",
                                             "expires_in": 1800, "interval": 5}).encode())
        if url == U["google_token"]:
            f = dict(urllib.parse.parse_qsl(body.decode()))
            assert f["client_secret"] == "GOCSPX-secret"
            if f["grant_type"] == cloudbackup.DEVICE_GRANT:
                self.polls += 1
                if self.polls < 2:
                    return Resp(428, {}, b'{"error": "authorization_pending"}')
                return Resp(200, {}, json.dumps({"access_token": "at", "refresh_token": self.refresh}).encode())
            if f["refresh_token"] != self.refresh:
                return Resp(400, {}, b'{"error": "invalid_grant"}')
            return Resp(200, {}, b'{"access_token": "at"}')
        if headers.get("Authorization") not in ("Bearer at", None):
            return Resp(401, {}, b"")
        if url.startswith(U["google_upload"]) and method == "POST":
            meta = json.loads(body)
            sid = self._id()
            self.sessions[sid] = {"meta": meta, "data": b"", "size": int(headers["X-Upload-Content-Length"])}
            return Resp(200, {"location": f"https://upload.test/s/{sid}"}, b"")
        if url.startswith("https://upload.test/s/"):
            s = self.sessions[url.rsplit("/", 1)[1]]
            m = re.match(r"bytes (\d+)-(\d+)/(\d+)", headers["Content-Range"])
            a, b, total = map(int, m.groups())
            assert a == len(s["data"]) and b - a + 1 == len(body) and total == s["size"]
            s["data"] += body
            if len(s["data"]) < total:
                assert len(body) % KB256 == 0
                return Resp(308, {"range": f"bytes=0-{b}"}, b"")
            fid = self._id()
            self.files[fid] = {"name": s["meta"]["name"], "parents": s["meta"]["parents"], "data": s["data"]}
            return Resp(200, {}, json.dumps({"id": fid}).encode())
        api = U["google_api"]
        if url.startswith(f"{api}/about"):
            return Resp(200, {}, b'{"user": {"emailAddress": "it@firma.cz"}}')
        if url.startswith(f"{api}/files?fields=id") and method == "POST":
            fid = self._id()
            self.files[fid] = {"name": json.loads(body)["name"], "folder": True, "parents": []}
            return Resp(200, {}, json.dumps({"id": fid}).encode())
        if url.startswith(f"{api}/files?") and method == "GET":
            parent = re.match(r"'([^']+)' in parents", _q(url)["q"]).group(1)
            files = [{"id": k, "name": v["name"], "size": str(len(v["data"]))} for k, v in self.files.items()
                     if parent in v.get("parents", [])]
            return Resp(200, {}, json.dumps({"files": files}).encode())
        m = re.match(re.escape(api) + r"/files/([^?]+)", url)
        if m:
            fid = m.group(1)
            if fid not in self.files:
                return Resp(404, {}, b"{}")
            if method == "DELETE":
                del self.files[fid]
                return Resp(204, {}, b"")
            return Resp(200, {}, json.dumps({"id": fid, "trashed": False}).encode())
        return Resp(400, {}, url.encode())


class FakeOneDrive:
    def __init__(self):
        self.files: dict[str, dict] = {}
        self.sessions = {}
        self.polls = 0
        self.refresh = "rt-ms-1"
        self.n = 0

    def __call__(self, method, url, headers=None, body=None, timeout=None):
        headers = headers or {}
        login = cloudbackup.URLS["ms_login"] + "/common/oauth2/v2.0/"
        graph = cloudbackup.URLS["ms_graph"]
        if url == login + "devicecode":
            return Resp(200, {}, json.dumps({"device_code": "DEV-M", "user_code": "F7KQ2MXP",
                                             "verification_uri": "https://microsoft.com/devicelogin",
                                             "expires_in": 900, "interval": 5}).encode())
        if url == login + "token":
            f = dict(urllib.parse.parse_qsl(body.decode()))
            if f["grant_type"] == cloudbackup.DEVICE_GRANT:
                self.polls += 1
                if self.polls == 1:
                    return Resp(400, {}, b'{"error": "slow_down"}')
                return Resp(200, {}, json.dumps({"access_token": "at", "refresh_token": self.refresh}).encode())
            if f["refresh_token"] != self.refresh:
                return Resp(400, {}, b'{"error": "invalid_grant", "error_description": "AADSTS70000"}')
            n = int(self.refresh.rsplit("-", 1)[1]) + 1
            self.refresh = f"rt-ms-{n}"  # rotace
            return Resp(200, {}, json.dumps({"access_token": "at", "refresh_token": self.refresh}).encode())
        root = f"{graph}/me/drive/special/approot"
        if url.startswith("https://up.test/"):
            assert "Authorization" not in headers  # pre-signed URL
            s = self.sessions[url]
            if method == "DELETE":
                return Resp(204, {}, b"")
            a, b, total = map(int, re.match(r"bytes (\d+)-(\d+)/(\d+)", headers["Content-Range"]).groups())
            assert a == len(s["data"])
            s["data"] += body
            if len(s["data"]) < total:
                assert len(body) % KB320 == 0
                return Resp(202, {}, b"{}")
            self.n += 1
            self.files[f"i{self.n}"] = {"name": s["name"], "data": s["data"]}
            return Resp(201, {}, b"{}")
        if headers.get("Authorization") != "Bearer at":
            return Resp(401, {}, b"")
        m = re.match(re.escape(root) + r":/([^:]+):/createUploadSession", url)
        if m:
            u = f"https://up.test/{len(self.sessions)}"
            self.sessions[u] = {"name": urllib.parse.unquote(m.group(1)), "data": b""}
            return Resp(200, {}, json.dumps({"uploadUrl": u}).encode())
        if url.startswith(root + "/children"):
            items = [{"id": k, "name": v["name"], "size": len(v["data"])} for k, v in self.files.items()]
            # paging: two at a time
            skip = int(_q(url).get("skip", 0))
            page = items[skip:skip + 2]
            nxt = f"{root}/children?skip={skip + 2}" if skip + 2 < len(items) else None
            return Resp(200, {}, json.dumps({"value": page, **({"@odata.nextLink": nxt} if nxt else {})}).encode())
        if url.startswith(root):
            return Resp(200, {}, b'{"name": "MikroTik Controller"}')
        m = re.match(re.escape(graph) + r"/me/drive/items/(.+)", url)
        if m and method == "DELETE":
            self.files.pop(m.group(1), None)
            return Resp(204, {}, b"")
        return Resp(400, {}, url.encode())


def _backups(d: Path, n: int, size: int = 3 * 1024 * 1024 + 123) -> list[Path]:
    d.mkdir(parents=True, exist_ok=True)
    out = []
    for i in range(n):
        p = d / f"mtc-vm-202610{10 + i:02d}-023000.mtcbak"
        p.write_bytes(os.urandom(size))
        out.append(p)
    return out


def _env():
    from test_modules import _env as env
    return env()


def test_plan_validation_and_due():
    p = backupplan.validate({"time": "03:15", "days": [7, 1, 1], "keep": "30"})
    assert p == {"enabled": True, "time": "03:15", "days": [1, 7], "keep": 30, "weekly": 0, "monthly": 0}
    assert backupplan.validate({"keep": 14, "weekly": "8", "monthly": 12})["monthly"] == 12
    for bad in ({"time": "25:00"}, {"days": []}, {"days": [8]}, {"keep": 0}, {"time": "3:15"}, {"monthly": 121}, {"weekly": -1}):
        try:
            backupplan.validate(bad)
            raise AssertionError(bad)
        except ServiceError:
            pass
    tz = dt.timezone(dt.timedelta(hours=2))
    mon = dt.datetime(2026, 10, 19, 3, 20, tzinfo=tz)  # Monday after 03:15
    assert backupplan.due(p, mon, last_backup=None)
    assert not backupplan.due(p, mon.replace(hour=3, minute=0), None)  # not time yet
    assert not backupplan.due(p, mon, last_backup=mon.replace(minute=16))  # already done (even manually)
    assert backupplan.due(p, mon.replace(hour=22), last_backup=mon - dt.timedelta(days=1))  # catch up the same day
    assert not backupplan.due(p, mon + dt.timedelta(days=1), None)  # Tuesday is not in the schedule
    err = mon.replace(minute=17)
    assert not backupplan.due(p, mon.replace(minute=40), None, last_error_at=err)  # after an error an hour's pause
    assert backupplan.due(p, mon.replace(hour=4, minute=30), None, last_error_at=err)
    assert not backupplan.due({**p, "enabled": False}, mon, None)
    assert backupplan.max_gap_hours(p) == 6 * 24  # Sunday → Monday 1 day, Monday → Sunday 6 days
    assert backupplan.max_gap_hours(backupplan.defaults()) == 24


def test_tiered_retention(tmp_path):
    """Last N + weekly + monthly: the oldest backup of a period stays, foreign files are not deleted."""
    from mtcontroller import retention, sysbackup

    daily = [f"mtc-vm-{d:%Y%m%d}-023000.mtcbak" for d in (dt.date(2025, 9, 1) + dt.timedelta(days=i) for i in range(450))]
    kept = retention.select(daily, 14, 0, 12)
    newest = sorted(daily)[-14:]
    assert set(newest) <= kept and len(kept) == 14 + 12                      # last 14 + the first backup of 12 months
    monthly = sorted(kept - set(newest))
    assert all(n[-16:-14] == "01" for n in monthly)
    assert monthly[0] == "mtc-vm-20251201-023000.mtcbak" and monthly[-1] == "mtc-vm-20261101-023000.mtcbak"
    assert retention.select(daily, 14) == set(newest)                        # without tiers as before
    wk = retention.select(daily, 3, 4, 0)
    assert len(wk) == 6 and "mtc-vm-20261123-023000.mtcbak" in wk            # the last 3 + Mondays of 3 older weeks
    assert "poznamky.txt" in retention.select(daily + ["poznamky.txt"], 1)   # without a time in the name = do not delete
    assert retention.describe(14, 0, 12) == "posledních 14, měsíční 12×"
    # local pruning: backups only on the 1st and 15th of the month, keep the last 2 + 3 monthly
    for n in [x for x in daily if x[-16:-14] in ("01", "15")][-10:]:
        (tmp_path / n).write_bytes(b"x")
    removed = sysbackup.prune(tmp_path, 2, 0, 3)
    left = sorted(p.name[-22:-7] for p in tmp_path.iterdir())
    assert left == ["20260901-023000", "20261001-023000", "20261101-023000", "20261115-023000"] and len(removed) == 6


class FakeDropbox:
    """Imitated Dropbox API: PKCE code exchange, upload in one call and by session, listing, deletion."""

    def __init__(self):
        self.files: dict[str, bytes] = {}
        self.sessions: dict[str, bytearray] = {}
        self.verifier_ok = None
        self.calls = []

    def __call__(self, method, url, headers=None, body=None, timeout=None):
        headers = headers or {}
        self.calls.append(url.rsplit("/2/", 1)[-1] if "/2/" in url else url)
        if url == cloudbackup.URLS["dropbox_token"]:
            f = dict(urllib.parse.parse_qsl(body.decode()))
            if f["grant_type"] == "authorization_code":
                import hashlib
                ch = base64.urlsafe_b64encode(hashlib.sha256(f["code_verifier"].encode()).digest()).rstrip(b"=").decode()
                self.verifier_ok = ch == self.challenge and "client_secret" not in f
                if f["code"] != "KOD-Z-DROPBOXU-123":
                    return Resp(400, {}, b'{"error": "invalid_grant"}')
                return Resp(200, {}, b'{"access_token": "at-1", "refresh_token": "rt-dropbox", "expires_in": 14400}')
            if f.get("refresh_token") != "rt-dropbox":
                return Resp(400, {}, b'{"error": "invalid_grant"}')
            return Resp(200, {}, b'{"access_token": "at-2", "expires_in": 14400}')
        if headers.get("Authorization") != "Bearer at-2":
            return Resp(401, {}, b"{}")
        arg = json.loads(headers["Dropbox-API-Arg"]) if "Dropbox-API-Arg" in headers else json.loads(body or b"null")
        ep = url.rsplit("/2/", 1)[-1]
        if ep == "users/get_current_account":
            return Resp(200, {}, b'{"email": "it@firma.cz"}')
        if ep == "files/upload":
            self.files[arg["path"]] = body
            return Resp(200, {}, b"{}")
        if ep == "files/upload_session/start":
            self.sessions["S1"] = bytearray(body)
            return Resp(200, {}, b'{"session_id": "S1"}')
        if ep in ("files/upload_session/append_v2", "files/upload_session/finish"):
            buf = self.sessions[arg["cursor"]["session_id"]]
            assert arg["cursor"]["offset"] == len(buf), "offset musí sedět"
            buf += body
            if ep.endswith("finish"):
                self.files[arg["commit"]["path"]] = bytes(buf)
            return Resp(200, {}, b"{}")
        if ep == "files/list_folder":
            ent = [{".tag": "file", "name": k.rsplit("/", 1)[1], "path_lower": k.lower(), "size": len(v)}
                   for k, v in self.files.items() if k.rsplit("/", 1)[0] == arg["path"]]
            if not ent and arg["path"]:
                return Resp(409, {}, b'{"error_summary": "path/not_found/"}')
            return Resp(200, {}, json.dumps({"entries": ent + [{".tag": "file", "name": "cizi.txt"}], "has_more": False}).encode())
        if ep == "files/delete_v2":
            for k in list(self.files):
                if k.lower() == arg["path"]:
                    del self.files[k]
            return Resp(200, {}, b"{}")
        return Resp(400, {}, ep.encode())


def test_dropbox_pkce_upload_and_monthly_retention(monkeypatch):
    db, name, settings, box, app, tid, sid = _env()
    try:
        d = FakeDropbox()
        for bad in ({"client_id": "Velke-Pismeno"}, {"client_id": "abc"}, {"client_id": "abcd1234efgh", "folder": "../x"}):
            try:
                cloudbackup.validate("dropbox", bad)
                raise AssertionError(bad)
            except ServiceError:
                pass
        t = cloudbackup.create(db, box, {"kind": "dropbox", "client_id": "abcd1234efgh567", "folder": "zalohy",
                                         "keep": 2, "monthly": 3})
        assert cloudbackup.needs_auth(_load(db, box, t))
        dev = cloudbackup.device_start(db, box, t)
        q = _q(dev["url"])
        assert dev["paste"] and dev["url"].startswith("https://www.dropbox.com/oauth2/authorize?")
        assert q["client_id"] == "abcd1234efgh567" and q["token_access_type"] == "offline" and q["code_challenge_method"] == "S256"
        assert "redirect_uri" not in q and "client_secret" not in dev["url"]
        d.challenge = q["code_challenge"]
        pub = [x for x in cloudbackup.listing(db) if x["id"] == t][0]
        assert pub["auth"]["paste"] and pub["monthly"] == 3 and "code_verifier" not in json.dumps(pub)
        assert cloudbackup.device_poll(db, box, t, req=d)["state"] == "pending"
        try:
            cloudbackup.auth_code(db, box, t, "SPATNY-KOD-000000", req=d)
            raise AssertionError("špatný kód prošel")
        except cloudbackup.CloudError as e:
            assert "znovu" in str(e)
        dev = cloudbackup.device_start(db, box, t)                # after an error a new attempt (new verifier)
        d.challenge = _q(dev["url"])["code_challenge"]
        assert cloudbackup.auth_code(db, box, t, " KOD-Z-DROPBOXU-123 ", req=d) == {"state": "done"} and d.verifier_ok
        tt = _load(db, box, t)
        assert tt.secret["refresh_token"] == "rt-dropbox" and "code_verifier" not in tt.secret and tt.status["authorized"]
        assert "client_secret" not in tt.secret
        assert cloudbackup.check(db, box, t, req=d) == "it@firma.cz · /zalohy"   # the folder does not exist yet – no matter
        # backups on the 1st and 15th over 4 months: the last 2 + the first of the last 3 months stay
        tmp = Path(tempfile.mkdtemp())
        names = [f"mtc-vm-2026{m:02d}{day:02d}-023000.mtcbak" for m in (8, 9, 10, 11) for day in (1, 15)]
        monkeypatch.setattr(cloudbackup, "DROPBOX_SMALL", 1024 * 1024)
        monkeypatch.setattr(cloudbackup, "DROPBOX_CHUNK", 512 * 1024)
        for i, n in enumerate(names):
            f = tmp / n
            f.write_bytes(os.urandom(1300 * 1024 if i == len(names) - 1 else 2048))   # the last one goes by session in parts
            assert cloudbackup.upload_one(db, box, _load(db, box, t), f, d)["ok"]
        assert sorted(k.rsplit("/", 1)[1][7:15] for k in d.files) == ["20260901", "20261001", "20261101", "20261115"]
        assert d.files["/zalohy/" + names[-1]] == (tmp / names[-1]).read_bytes()
        assert d.calls.count("files/upload_session/append_v2") == 1 and "files/upload_session/finish" in d.calls
        assert _load(db, box, t).status["remote_count"] == 4
        # verifying that the backup really is in the storage and has the right size
        v = cloudbackup.verify(db, box, t, tmp, req=d)
        assert v["ok"] and v["count"] == 4 and v["newest"] == names[-1] and v["size_ok"] and not v["missing"]
        key = "/zalohy/" + names[-1]
        d.files[key] = d.files[key][:-10]                                   # a damaged (shorter) copy
        v = cloudbackup.verify(db, box, t, tmp, req=d)
        assert not v["ok"] and v["size_ok"] is False and not v["missing"]
        del d.files[key]
        v = cloudbackup.verify(db, box, t, tmp, req=d)
        assert not v["ok"] and v["missing"] and v["count"] == 3 and _load(db, box, t).status["verified"]["missing"]
        d.files[key] = (tmp / names[-1]).read_bytes()
        c = __import__("test_flow")._login(app)
        r = c.patch(f"/api/admin/system/backup-targets/{t}", json_body={"monthly": 12, "weekly": 4})
        assert r.status_code == 200 and (_load(db, box, t).monthly, _load(db, box, t).weekly) == (12, 4)
        assert c.post(f"/api/admin/system/backup-targets/{t}/code", json_body={"code": "x"}).status_code == 400
    finally:
        drop_db(name)


def test_nextcloud_upload_chunked_and_retention():
    db, name, settings, box, app, tid, sid = _env()
    try:
      with small_chunks():
        nc = FakeNextcloud()
        t = cloudbackup.create(db, box, {"kind": "nextcloud", "url": "https://cloud.test/", "user": "mtc",
                                         "password": "app-pass-1234", "folder": "Zálohy/MTC", "keep": 2})
        # the password only encrypted in the DB
        with operator_scope(db) as tx:
            r = tx.fetchone("SELECT config, ciphertext FROM backup_target WHERE id = %(i)s", {"i": t})
        assert b"app-pass" not in bytes(r["ciphertext"]) and "password" not in r["config"]
        assert "cloud.test" in cloudbackup.check(db, box, t, req=nc)
        tmp = Path(tempfile.mkdtemp())
        files = _backups(tmp, 3)
        small = tmp / "mtc-vm-20261001-023000.mtcbak"
        small.write_bytes(b"x" * 100)
        assert cloudbackup.upload_one(db, box, _load(db, box, t), small, nc)["ok"]
        assert not any(u for u in nc.calls if "/uploads/" in u[1])  # a small file in one PUT
        for f in files:
            r = cloudbackup.upload_one(db, box, _load(db, box, t), f, nc)
            assert r["ok"], r
        names = sorted(p.rsplit("/", 1)[1] for p in nc.files)
        assert names == [files[1].name, files[2].name]  # keeps the last 2
        assert nc.files["/files/mtc/Zálohy/MTC/" + files[2].name] == files[2].read_bytes()
        assert not nc.uploads  # unfinished upload cleaned up
        st = _load(db, box, t).status
        assert st["last_file"] == files[2].name and st["last_error"] is None
        # wrong password → the error is recorded, the next attempt only after the delay
        cloudbackup.update(db, box, t, {"password": "spatne-heslo-999"})
        r = cloudbackup.upload_one(db, box, _load(db, box, t), files[2], nc)
        assert not r["ok"] and "heslo aplikace" in r["error"]
        st = _load(db, box, t).status
        assert st["attempts"] == 1 and st["next_try"] > time.time() + 600
        # editing without a password does not change the password
        cloudbackup.update(db, box, t, {"keep": 5})
        assert _load(db, box, t).secret["password"] == "spatne-heslo-999"
        with operator_scope(db) as tx:
            acts = [x["action"] for x in tx.fetchall("SELECT action FROM audit_log WHERE target LIKE 'backup_target:%'")]
        assert {"system.backup_target_create", "system.backup_upload", "system.backup_upload_failed",
                "system.backup_target_update"} <= set(acts)
    finally:
        drop_db(name)


class small_chunks:
    """1280 KiB = a multiple of 256 KiB (Google) and 320 KiB (OneDrive) – more parts even for a small file."""

    def __enter__(self):
        self.old = cloudbackup.CHUNK, cloudbackup.SMALL
        cloudbackup.CHUNK = cloudbackup.SMALL = 1280 * 1024

    def __exit__(self, *a):
        cloudbackup.CHUNK, cloudbackup.SMALL = self.old


def _load(db, box, t):
    with operator_scope(db) as tx:
        return cloudbackup.load(tx, box, t)


def test_validation():
    for kind, data, err in (
            ("nextcloud", {"url": "http://cloud.test", "user": "a", "password": "x" * 10}, "https"),
            ("nextcloud", {"url": "https://cloud.test", "user": "a", "password": "x" * 10, "folder": "../etc"}, "složka"),
            ("gdrive", {"client_id": "abc", "client_secret": "s" * 10}, "Client ID"),
            ("onedrive", {"client_id": "nope"}, "GUID"),
            ("onedrive", {"client_id": "0b1c2d3e-0000-4000-8000-00000000abcd", "tenant": "x/../y"}, "tenant")):
        try:
            cloudbackup.validate(kind, data)
            raise AssertionError((kind, data))
        except ServiceError as e:
            assert err in str(e), (err, str(e))


def test_google_drive_device_flow_upload_retention():
    db, name, settings, box, app, tid, sid = _env()
    try:
      with small_chunks():
        g = FakeGoogle()
        t = cloudbackup.create(db, box, {"kind": "gdrive", "client_id": "123-abc.apps.googleusercontent.com",
                                         "client_secret": "GOCSPX-secret", "keep": 2})
        assert cloudbackup.needs_auth(_load(db, box, t))
        dev = cloudbackup.device_start(db, box, t, req=g)
        assert dev["user_code"] == "ABCD-EFGH" and "google.com/device" in dev["url"]
        pub = [x for x in cloudbackup.listing(db) if x["id"] == t][0]
        assert pub["auth"]["user_code"] == "ABCD-EFGH" and "DEV-G" not in json.dumps(pub)
        # the API is not asked sooner than the interval
        assert cloudbackup.device_poll(db, box, t, req=g)["state"] == "pending" and g.polls == 0
        now = time.time() + 6
        assert cloudbackup.device_poll(db, box, t, req=g, now=now)["state"] == "pending" and g.polls == 1
        assert cloudbackup.device_poll(db, box, t, req=g, now=now + 6)["state"] == "done"
        tt = _load(db, box, t)
        assert tt.secret["refresh_token"] == "rt-google" and "device_code" not in tt.secret and tt.status["authorized"]
        assert "it@firma.cz" in cloudbackup.check(db, box, t, req=g)
        tmp = Path(tempfile.mkdtemp())
        files = _backups(tmp, 3)
        for f in files:
            assert cloudbackup.upload_one(db, box, _load(db, box, t), f, g)["ok"]
        stored = {v["name"]: v["data"] for v in g.files.values() if not v.get("folder")}
        assert sorted(stored) == [files[1].name, files[2].name] and stored[files[2].name] == files[2].read_bytes()
        folder = [k for k, v in g.files.items() if v.get("folder")]
        assert len(folder) == 1 and _load(db, box, t).config["folder_id"] == folder[0]  # the folder only once
        # revoked access → the target is marked as not logged in
        g.refresh = "jiny"
        r = cloudbackup.upload_one(db, box, _load(db, box, t), files[2], g)
        assert not r["ok"] and "přihlas" in r["error"]
        assert not _load(db, box, t).status["authorized"] and cloudbackup.needs_auth(_load(db, box, t))
    finally:
        drop_db(name)


def test_onedrive_rotating_token_and_paging():
    db, name, settings, box, app, tid, sid = _env()
    try:
      with small_chunks():
        m = FakeOneDrive()
        t = cloudbackup.create(db, box, {"kind": "onedrive", "client_id": "0b1c2d3e-0000-4000-8000-00000000abcd",
                                         "keep": 3})
        cloudbackup.device_start(db, box, t, req=m)
        now = time.time() + 6
        r = cloudbackup.device_poll(db, box, t, req=m, now=now)
        assert r["state"] == "pending" and r["interval"] == 10  # slow_down → longer interval
        assert cloudbackup.device_poll(db, box, t, req=m, now=now + 11)["state"] == "done"
        tmp = Path(tempfile.mkdtemp())
        files = _backups(tmp, 5)
        for f in files:
            assert cloudbackup.upload_one(db, box, _load(db, box, t), f, m)["ok"]
        # every refresh returns a new refresh token – it must be stored, otherwise the next run would fail
        assert _load(db, box, t).secret["refresh_token"] == m.refresh == "rt-ms-6"
        assert sorted(v["name"] for v in m.files.values()) == [f.name for f in files[2:]]
        assert "MikroTik Controller" in cloudbackup.check(db, box, t, req=m)
    finally:
        drop_db(name)


def test_worker_sync_pending_and_force():
    db, name, settings, box, app, tid, sid = _env()
    try:
        nc = FakeNextcloud()
        t = cloudbackup.create(db, box, {"kind": "nextcloud", "url": "https://cloud.test", "user": "mtc",
                                         "password": "app-pass-1234"})
        g = cloudbackup.create(db, box, {"kind": "gdrive", "client_id": "123-abc.apps.googleusercontent.com",
                                         "client_secret": "GOCSPX-secret"})
        tmp = Path(tempfile.mkdtemp())
        assert cloudbackup.sync(db, box, tmp, req=nc, background=False) == 0  # no backup
        files = _backups(tmp, 2, size=1000)
        # Google not logged in → skipped; Nextcloud gets the newest
        assert [x[0].id for x in cloudbackup.pending(db, box, tmp)] == [t]
        assert cloudbackup.sync(db, box, tmp, req=nc, background=False) == 1
        assert list(nc.files) == ["/files/mtc/MikroTik-Controller/" + files[1].name]
        assert cloudbackup.sync(db, box, tmp, req=nc, background=False) == 0  # already there
        cloudbackup.request_upload(db, t)
        assert cloudbackup.sync(db, box, tmp, req=nc, background=False) == 1  # "Send now"
        assert not _load(db, box, t).status["force"]
        from mtcontroller import doctor
        ch = {c.name: c for c in doctor.check_backup_targets(db)}
        assert ch["cíl Nextcloud"].status == doctor.OK and ch["cíl Google Drive"].status == doctor.FAIL
        assert g
    finally:
        drop_db(name)


def test_system_alerts_notify_once():
    db, name, settings, box, app, tid, sid = _env()
    try:
        tmp = Path(tempfile.mkdtemp())
        settings.paths.data_dir = tmp
        settings.backup.dir = tmp / "bk"
        from mtcontroller.config import NotifyTarget
        (tmp / "s").write_text("secret")
        settings.notify = [NotifyTarget(name="ops", kind="json", url="https://hook.test/x", secret_file=tmp / "s"),
                           NotifyTarget(name="zakaznik", kind="json", url="https://hook.test/y", secret_file=tmp / "s",
                                        tenants=[tid])]
        sent = []

        def post(url, body, headers):
            sent.append((url, json.loads(body)))
            return 200

        old = _backups(settings.backup.dir, 1, size=10)[0]
        t0 = time.time() - 3 * 86400
        os.utime(old, (t0, t0))
        act = sysalerts.reconcile(db, settings, post=post)
        assert "backup_stale" in act and len(sent) == 1 and sent[0][0] == "https://hook.test/x"  # only the operator target
        assert "h stará" in sent[0][1]["text"]
        sysalerts.reconcile(db, settings, post=post)
        assert len(sent) == 1  # not the second time
        os.utime(old, None)  # fresh backup
        assert sysalerts.reconcile(db, settings, post=post) == {}
        assert len(sent) == 2 and sent[1][1]["resolved"]
        # a target that fails repeatedly
        t = cloudbackup.create(db, box, {"kind": "nextcloud", "url": "https://cloud.test", "user": "mtc",
                                         "password": "app-pass-1234"})
        with operator_scope(db) as tx:
            cloudbackup.set_status(tx, t, last_error="HTTP 507", attempts=2)
        assert f"cloud_{t}" in sysalerts.reconcile(db, settings, post=post)
        backupplan.save(db, {"enabled": False})
        assert "backup_disabled" in sysalerts.read(settings) or "backup_disabled" in sysalerts.reconcile(db, settings, post=post)
    finally:
        drop_db(name)


def test_backup_endpoints_plan_targets():
    from test_flow import _login

    from mtcontroller.web.app import AppState, create_app

    db, name, settings, box, app, tid, sid = _env()
    try:
        tmp = Path(tempfile.mkdtemp())
        settings.paths.data_dir = tmp
        settings.backup.dir = tmp / "bk"
        c = _login(create_app(AppState(settings, db, box, [])))
        b = c.get("/api/admin/system/backups").json()
        assert b["plan"] == backupplan.defaults(14) and b["targets"] == []
        r = c.put("/api/admin/system/backup-plan", json_body={"enabled": True, "time": "01:05", "days": [1, 3, 5], "keep": 7})
        assert r.status_code == 200 and r.json()["plan"]["days"] == [1, 3, 5]
        assert c.put("/api/admin/system/backup-plan", json_body={"time": "x"}).status_code == 400
        assert c.get("/api/admin/system/backups").json()["keep"] == 7
        r = c.post("/api/admin/system/backup-targets", json_body={"kind": "nextcloud", "url": "https://cloud.test",
                                                                   "user": "mtc", "password": "app-pass-1234"})
        assert r.status_code == 200, r.text
        t = r.json()["id"]
        lst = c.get("/api/admin/system/backups").json()["targets"]
        assert lst[0]["id"] == t and "password" not in json.dumps(lst) and "app-pass" not in json.dumps(lst)
        assert c.patch(f"/api/admin/system/backup-targets/{t}", json_body={"enabled": False}).status_code == 200
        assert c.post(f"/api/admin/system/backup-targets/{t}/upload", json_body={}).status_code == 200
        assert c.post(f"/api/admin/system/backup-targets/{t}/nesmysl", json_body={}).status_code == 404
        assert c.post(f"/api/admin/system/backup-targets/{t}/auth", json_body={}).status_code == 400  # Nextcloud heslem
        assert c.delete(f"/api/admin/system/backup-targets/{t}").status_code == 200
        r = c.post(f"/api/admin/tenants/{tid}/users", json_body={"email": "t@firma.cz", "role": "tenant_admin"})
        u = _login(create_app(AppState(settings, db, box, [])), "t@firma.cz", r.json()["temp_password"])
        assert u.post("/api/admin/system/backup-targets", json_body={"kind": "nextcloud"}).status_code == 404
        assert u.put("/api/admin/system/backup-plan", json_body={}).status_code == 404
        with operator_scope(db) as tx:
            acts = {x["action"] for x in tx.fetchall("SELECT action FROM audit_log")}
        assert {"system.backup_plan", "system.backup_target_create", "system.backup_target_delete",
                "system.backup_target_upload_request"} <= acts
    finally:
        drop_db(name)


def test_http_client_keeps_308_and_errors():
    """Real urllib: 308 (Google "continue") must not be taken as a redirect, 4xx returns the body."""
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_PUT(self):
            n = int(self.headers["Content-Length"])
            self.rfile.read(n)
            code = 308 if self.path == "/part" else 403
            self.send_response(code)
            if code == 308:
                self.send_header("Range", f"bytes=0-{n - 1}")
            body = b"" if code == 308 else b'{"error": {"message": "storageQuotaExceeded"}}'
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        r = cloudbackup.http("PUT", base + "/part", {"Content-Range": "bytes 0-3/8"}, b"abcd")
        assert r.status == 308 and r.headers["range"] == "bytes=0-3"
        r = cloudbackup.http("PUT", base + "/full", {}, b"abcd")
        assert r.status == 403 and "storageQuotaExceeded" in str(cloudbackup._err(r, "x"))
        try:
            cloudbackup.http("GET", "http://cloud.test/")
            raise AssertionError("http prošlo")
        except cloudbackup.CloudError as e:
            assert "HTTPS" in str(e)
    finally:
        srv.shutdown()
