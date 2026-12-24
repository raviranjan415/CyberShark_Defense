"""
CyberShark Defense — Lightweight Async Network Syslog Receiver (UDP / TCP / optional TLS)
Parses RFC 3164, RFC 5424, CEF, and LEEF lines and forwards normalized telemetry
into the canonical ingest pipeline with tenant/source tagging.
"""

import asyncio
import ipaddress
import logging
import ssl
from typing import Any, Dict, Optional

from backend.config import settings
from backend.engine.normalizer import parse_syslog_message

logger = logging.getLogger("cybershark.syslog_receiver")


class _SyslogUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, handler):
        self._handler = handler

    def datagram_received(self, data: bytes, addr):
        source_ip = addr[0] if addr else None
        if not self._handler.source_allowed(source_ip):
            self._handler.rejected_count += 1
            return
        # Bounded concurrency: a UDP flood must never create unbounded tasks (memory DoS). Excess is dropped + counted.
        if len(self._handler._tasks) >= settings.SYSLOG_MAX_INFLIGHT:
            self._handler.dropped_count += 1
            return
        text = data[:65535].decode("utf-8", errors="replace")
        task = asyncio.create_task(self._handler.process_payload(text, source_ip=source_ip, proto="UDP"))
        self._handler._tasks.add(task)  # strong reference: un-referenced asyncio tasks can be garbage-collected mid-flight
        task.add_done_callback(self._handler._tasks.discard)


class AsyncSyslogReceiver:
    def __init__(self):
        self._udp_transport: Optional[asyncio.DatagramTransport] = None
        self._tcp_server: Optional[asyncio.AbstractServer] = None
        self.running = False
        self.udp_port: Optional[int] = None
        self.tcp_port: Optional[int] = None
        self.received_count = 0
        self.error_count = 0
        self.dropped_count = 0
        self.rejected_count = 0
        self._tasks: set = set()
        self._tcp_clients = 0

    def source_allowed(self, source_ip: Optional[str]) -> bool:
        raw = (settings.SYSLOG_ALLOWED_SOURCES or "").strip()
        if not raw:
            return True
        try:
            addr = ipaddress.ip_address(str(source_ip))
        except ValueError:
            return False
        for item in (x.strip() for x in raw.split(",") if x.strip()):
            try:
                if addr in ipaddress.ip_network(item, strict=False):
                    return True
            except ValueError:
                continue
        return False

    async def process_payload(
        self,
        raw_payload: str,
        source_ip: Optional[str] = None,
        proto: str = "UDP",
        org_id: Optional[str] = None,
    ) -> int:
        lines = [ln.strip() for ln in raw_payload.splitlines() if ln.strip()]
        if not lines:
            return 0
        target_org = org_id or settings.SYSLOG_DEFAULT_ORG_ID or "ORG-CYBERSHARK"
        parsed = [parse_syslog_message(ln, fallback_ip=source_ip) for ln in lines]
        self.received_count += len(parsed)

        def _ingest_sync():
            from backend.api.routers.ingest import ingest_canonical_events
            return ingest_canonical_events(
                parsed,
                org_id=target_org,
                default_source=f"Syslog/{proto}",
                default_source_type="SYSLOG_RECEIVER",
                ingest_channel=f"SYSLOG_{proto}",
            )

        try:
            res = await asyncio.to_thread(_ingest_sync)
            return int(res.get("accepted", 0))
        except Exception as exc:
            self.error_count += 1
            logger.error("[SyslogReceiver] Ingestion error from %s (%s): %s", source_ip, proto, exc)
            return 0

    async def _handle_tcp_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername")
        src_ip = peer[0] if peer else None
        if not self.source_allowed(src_ip) or self._tcp_clients >= settings.SYSLOG_TCP_MAX_CLIENTS:
            self.rejected_count += 1
            writer.close()
            return
        self._tcp_clients += 1
        try:
            while True:
                # Idle timeout stops slow-loris style connection hoarding; over-long lines raise and close the client.
                line = await asyncio.wait_for(reader.readline(), timeout=settings.SYSLOG_TCP_IDLE_SECONDS)
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").strip()
                if text:
                    await self.process_payload(text, source_ip=src_ip, proto="TCP")
        except Exception as exc:
            self.error_count += 1
            logger.debug("[SyslogReceiver] TCP client closed (%s): %s", src_ip, exc)
        finally:
            self._tcp_clients -= 1
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def start(
        self,
        host: Optional[str] = None,
        udp_port: Optional[int] = None,
        tcp_port: Optional[int] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> Dict[str, Any]:
        if self.running:
            return self.status()
        bind_host = host or settings.SYSLOG_HOST
        u_port = settings.SYSLOG_UDP_PORT if udp_port is None else udp_port
        t_port = settings.SYSLOG_TCP_PORT if tcp_port is None else tcp_port
        loop = asyncio.get_running_loop()

        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _SyslogUDPProtocol(self),
                local_addr=(bind_host, u_port),
            )
            self._udp_transport = transport
            sock = transport.get_extra_info("sockname")
            self.udp_port = sock[1] if sock else u_port
        except Exception as exc:
            logger.warning("[SyslogReceiver] Failed binding UDP %s:%s: %s", bind_host, u_port, exc)

        try:
            self._tcp_server = await asyncio.start_server(
                self._handle_tcp_client,
                host=bind_host,
                port=t_port,
                ssl=ssl_context,
            )
            socks = self._tcp_server.sockets or []
            self.tcp_port = socks[0].getsockname()[1] if socks else t_port
        except Exception as exc:
            logger.warning("[SyslogReceiver] Failed binding TCP %s:%s: %s", bind_host, t_port, exc)

        self.running = bool(self._udp_transport or self._tcp_server)
        logger.info("[SyslogReceiver] Active UDP=%s TCP=%s", self.udp_port, self.tcp_port)
        return self.status()

    async def stop(self):
        if self._udp_transport:
            self._udp_transport.close()
            self._udp_transport = None
        if self._tcp_server:
            self._tcp_server.close()
            await self._tcp_server.wait_closed()
            self._tcp_server = None
        self.running = False
        if self._tasks:
            _, pending = await asyncio.wait(list(self._tasks), timeout=2)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

    def status(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "udpPort": self.udp_port,
            "tcpPort": self.tcp_port,
            "receivedCount": self.received_count,
            "errorCount": self.error_count,
            "droppedCount": self.dropped_count,
            "rejectedCount": self.rejected_count,
        }


syslog_receiver = AsyncSyslogReceiver()
