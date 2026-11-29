import datetime
import os
import socket
import time
import uuid
from typing import Any, Dict, List

import psutil

from cybershark_forwarder.collectors.base import BaseCollector


class SystemSnapshotCollector(BaseCollector):
    """
    Bounded host network/process snapshot collector.
    Runs on a configurable snapshot cadence (default 60s) rather than every
    event poll, clearly distinguishing state snapshots from real-time streams.
    Never fabricates telemetry when OS APIs raise AccessDenied.
    """

    def __init__(
        self,
        hostname: str | None = None,
        interval_seconds: float = 60.0,
        max_processes: int = 25,
        max_connections: int = 35,
    ):
        self.hostname = hostname or socket.gethostname()
        self.interval_seconds = max(15.0, float(interval_seconds))
        self.max_processes = max_processes
        self.max_connections = max_connections
        self._last_snapshot_at = 0.0
        self.collection_errors: Dict[str, str] = {}

    def start(self):
        pass

    def stop(self):
        pass

    def _collect_network_connections(self) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        try:
            conns = psutil.net_connections(kind="inet")
            # Prioritize LISTEN and ESTABLISHED external sockets
            conns_sorted = sorted(
                conns,
                key=lambda c: (
                    0 if c.status == "ESTABLISHED" and c.raddr else (1 if c.status == "LISTEN" else 2),
                    -(c.pid or 0),
                ),
            )
            for conn in conns_sorted[: self.max_connections]:
                laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else ""
                raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else ""
                results.append(
                    {
                        "pid": conn.pid,
                        "status": conn.status,
                        "local": laddr,
                        "remote": raddr,
                        "remoteIp": conn.raddr.ip if conn.raddr else None,
                        "remotePort": conn.raddr.port if conn.raddr else None,
                    }
                )
            self.collection_errors.pop("snapshot_network", None)
        except Exception as exc:
            self.collection_errors["snapshot_network"] = f"Network socket enumeration limited: {exc}"
        return results

    def _collect_processes(self) -> List[Dict[str, Any]]:
        procs: List[Dict[str, Any]] = []
        try:
            for p in psutil.process_iter(["pid", "ppid", "name", "username", "cmdline", "memory_percent"]):
                try:
                    info = p.info
                    cmd = " ".join(info.get("cmdline") or [])[:240]
                    procs.append(
                        {
                            "pid": info.get("pid"),
                            "ppid": info.get("ppid"),
                            "name": info.get("name"),
                            "user": info.get("username"),
                            "cmd": cmd,
                            "memPct": round(float(info.get("memory_percent") or 0.0), 2),
                        }
                    )
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
            procs.sort(key=lambda item: item.get("memPct", 0.0), reverse=True)
            self.collection_errors.pop("snapshot_processes", None)
        except Exception as exc:
            self.collection_errors["snapshot_processes"] = f"Process snapshot failed: {exc}"
        return procs[: self.max_processes]

    def collect(self) -> List[Dict[str, Any]]:
        now = time.time()
        if self._last_snapshot_at > 0 and (now - self._last_snapshot_at) < self.interval_seconds:
            return []
        self._last_snapshot_at = now

        ts = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
        procs = self._collect_processes()
        conns = self._collect_network_connections()
        external_established = [
            c for c in conns if c.get("status") == "ESTABLISHED" and c.get("remoteIp") and not str(c["remoteIp"]).startswith(("127.", "::1"))
        ]

        events: List[Dict[str, Any]] = []
        if procs or conns:
            events.append(
                {
                    "id": f"EVT-SNAP-{uuid.uuid4().hex[:10].upper()}",
                    "timestamp": ts,
                    "source": "HostSnapshot/Telemetry",
                    "telemetryKind": "snapshot",
                    "eventType": "Host Process & Network Snapshot",
                    "severity": "info",
                    "severityLabel": "INFORMATIONAL",
                    "riskScore": 5,
                    "confidence": 0.95,
                    "severityReason": "Scheduled periodic host process and socket inventory snapshot",
                    "host": self.hostname,
                    "osName": "Windows" if os.name == "nt" else "Linux",
                    "processCountSampled": len(procs),
                    "socketCountSampled": len(conns),
                    "externalConnectionCount": len(external_established),
                    "rawLog": (
                        f"[SNAPSHOT] host={self.hostname} top_procs={len(procs)} sockets={len(conns)} "
                        f"external_established={len(external_established)} "
                        f"sample_procs={','.join(p['name'] or '?' for p in procs[:8])}"
                    ),
                    "snapshotData": {
                        "topProcesses": procs[:12],
                        "activeConnections": conns[:15],
                    },
                }
            )
        return events
