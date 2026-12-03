"""
CyberShark Defense — Lightweight Async Network Syslog Receiver (UDP / TCP / optional TLS)
Parses RFC 3164, RFC 5424, CEF, and LEEF lines and forwards normalized telemetry
into the canonical ingest pipeline with tenant/source tagging.
"""

import asyncio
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
        text = data.decode("utf-8", errors="replace")
        source_ip = addr[0] if addr else None
        asyncio.create_task(self._handler.process_payload(text, source_ip=source_ip, proto="UDP"))


class AsyncSyslogReceiver:
    def __init__(self):
        self._udp_transport: Optional[asyncio.DatagramTransport] = None
        self._tcp_server: Optional[asyncio.AbstractServer] = None
        self.running = False
        self.udp_port: Optional[int] = None
        self.tcp_port: Optional[int] = None
        self.received_count = 0
        self.error_count = 0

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
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").strip()
                if text:
                    await self.process_payload(text, source_ip=src_ip, proto="TCP")
        except Exception as exc:
            self.error_count += 1
            logger.debug("[SyslogReceiver] TCP client closed (%s): %s", src_ip, exc)
        finally:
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

    def status(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "udpPort": self.udp_port,
            "tcpPort": self.tcp_port,
            "receivedCount": self.received_count,
            "errorCount": self.error_count,
        }


syslog_receiver = AsyncSyslogReceiver()
