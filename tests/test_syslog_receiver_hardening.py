import asyncio
import socket
import pytest
from backend.config import settings
from backend.engine.syslog_receiver import AsyncSyslogReceiver


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_udp_allowlist_blocks_unlisted_sources(monkeypatch):
    monkeypatch.setattr(settings, "SYSLOG_ALLOWED_SOURCES", "10.99.0.0/16")
    async def go():
        r = AsyncSyslogReceiver()
        await r.start(host="127.0.0.1", udp_port=0, tcp_port=0)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"<13>Dec 16 10:00:00 h app: hello", ("127.0.0.1", r.udp_port))
        await asyncio.sleep(0.3)
        st = r.status(); await r.stop(); return st
    st = _run(go())
    assert st["rejectedCount"] == 1 and st["receivedCount"] == 0


def test_udp_flood_is_bounded_not_unbounded_tasks(monkeypatch):
    monkeypatch.setattr(settings, "SYSLOG_ALLOWED_SOURCES", "")
    monkeypatch.setattr(settings, "SYSLOG_MAX_INFLIGHT", 8)
    async def go():
        r = AsyncSyslogReceiver()
        async def slow(*a, **k):
            await asyncio.sleep(0.5); return 1
        r.process_payload = slow
        await r.start(host="127.0.0.1", udp_port=0, tcp_port=0)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for i in range(200):
            s.sendto(b"<13>Dec 16 10:00:00 h app: flood", ("127.0.0.1", r.udp_port))
        await asyncio.sleep(0.2)
        inflight = len(r._tasks); st = r.status(); await r.stop(); return inflight, st
    inflight, st = _run(go())
    assert inflight <= 8, inflight
    assert st["droppedCount"] > 0


def test_tcp_idle_connection_is_closed(monkeypatch):
    monkeypatch.setattr(settings, "SYSLOG_ALLOWED_SOURCES", "")
    monkeypatch.setattr(settings, "SYSLOG_TCP_IDLE_SECONDS", 1)
    async def go():
        r = AsyncSyslogReceiver()
        await r.start(host="127.0.0.1", udp_port=0, tcp_port=0)
        reader, writer = await asyncio.open_connection("127.0.0.1", r.tcp_port)
        await asyncio.sleep(1.6)  # never send anything
        data = await asyncio.wait_for(reader.read(10), timeout=2)  # EOF => server closed us
        clients = r._tcp_clients; await r.stop(); writer.close(); return data, clients
    data, clients = _run(go())
    assert data == b"" and clients == 0
