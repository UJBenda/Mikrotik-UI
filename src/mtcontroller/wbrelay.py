"""WinBox relay through the controller: `python3 -m mtcontroller.wbrelay` (systemd: mtc-winbox.service).

Every 2 s it loads the running sessions (`winbox_session`, state `open`) and keeps a listening port for each:
- it accepts a connection only from the address the user requested the session from (others are closed at once);
- forwards it to port 8291 of the device (tunnel address). WinBox is encrypted from the client all the way to the
  device, the relay neither reads nor stores the data;
- a session that ended (expired, idle, ended) closes the port including open connections.
While at least one connection is open it writes the session's `last_active` (idleness is computed by the worker).
No dependencies outside the standard library (asyncio).
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import signal

from .db import Database, get_db, operator_scope
from .winbox import WINBOX_PORT

log = logging.getLogger("mtcontroller.wbrelay")
POLL = 2.0
ACTIVE_EVERY = 30.0
CONNECT_TIMEOUT = 8.0
BUF = 64 * 1024


def _norm(ip: str | None) -> str:
    try:
        a = ipaddress.ip_address(str(ip or "").split("%")[0])
        return str(a.ipv4_mapped or a) if isinstance(a, ipaddress.IPv6Address) else str(a)
    except ValueError:
        return ""


class Relay:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.servers: dict[str, asyncio.base_events.Server] = {}
        self.meta: dict[str, dict] = {}
        self.conns: dict[str, set[asyncio.Task]] = {}

    def sessions(self) -> list[dict]:
        with operator_scope(self.db) as tx:
            return tx.fetchall("""SELECT s.id, s.port, host(s.allow_ip) AS allow_ip, host(d.tunnel_ip) AS target
                                  FROM winbox_session s JOIN device d ON d.id = s.device_id
                                  WHERE s.status = 'open' AND s.expires_at > now() AND d.tunnel_ip IS NOT NULL""")

    def touch(self, ids: list[str]) -> None:
        with operator_scope(self.db) as tx:
            tx.execute("""UPDATE winbox_session SET last_active = now()
                          WHERE id::text = ANY(string_to_array(%(ids)s, ',')) AND status = 'open'""", {"ids": ",".join(ids)})

    async def pipe(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await r.read(BUF)
                if not data:
                    break
                w.write(data)
                await w.drain()
        except (ConnectionError, asyncio.IncompleteReadError, OSError):
            pass
        finally:
            try:
                w.close()
            except Exception:  # noqa: BLE001
                pass

    async def handle(self, sid: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        m = self.meta.get(sid)
        peer = _norm((writer.get_extra_info("peername") or ("",))[0])
        if not m or peer != _norm(m["allow_ip"]):
            log.warning("winbox %s: connection from %s refused (allowed address %s)", sid, peer, m and m["allow_ip"])
            writer.close()
            return
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(m["target"], WINBOX_PORT), CONNECT_TIMEOUT)
        except (OSError, asyncio.TimeoutError) as e:
            log.info("winbox %s: device %s:%d unreachable: %s", sid, m["target"], WINBOX_PORT, e)
            writer.close()
            return
        log.info("winbox %s: connection %s -> %s", sid, peer, m["target"])
        task = asyncio.current_task()
        self.conns.setdefault(sid, set()).add(task)
        try:
            await asyncio.gather(self.pipe(reader, uw), self.pipe(ur, writer))
        finally:
            self.conns.get(sid, set()).discard(task)

    async def sync(self) -> None:
        want = {str(r["id"]): r for r in await asyncio.to_thread(self.sessions)}
        for sid in [s for s in self.servers if s not in want]:
            srv = self.servers.pop(sid)
            srv.close()
            for t in list(self.conns.pop(sid, set())):
                t.cancel()
            self.meta.pop(sid, None)
            log.info("winbox %s: port closed", sid)
        for sid, r in want.items():
            self.meta[sid] = r
            if sid in self.servers:
                continue
            try:
                self.servers[sid] = await asyncio.start_server(
                    lambda rd, wr, sid=sid: self.handle(sid, rd, wr), host=None, port=int(r["port"]))
                log.info("winbox %s: port %s opened for %s", sid, r["port"], r["allow_ip"])
            except OSError as e:
                log.error("winbox %s: cannot open port %s: %s", sid, r["port"], e)

    async def run(self, stop: asyncio.Event) -> None:
        loop = asyncio.get_running_loop()
        last_touch = 0.0
        while not stop.is_set():
            try:
                await self.sync()
                busy = [sid for sid, ts in self.conns.items() if ts]
                if busy and loop.time() - last_touch >= ACTIVE_EVERY:
                    await asyncio.to_thread(self.touch, busy)
                    last_touch = loop.time()
            except Exception:  # noqa: BLE001 – a DB outage must not break the relay
                log.exception("session synchronization failed")
            try:
                await asyncio.wait_for(stop.wait(), POLL)
            except asyncio.TimeoutError:
                pass
        for srv in self.servers.values():
            srv.close()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    relay = Relay(get_db())

    async def go() -> None:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for s in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(s, stop.set)
        await relay.run(stop)

    asyncio.run(go())


if __name__ == "__main__":
    main()
