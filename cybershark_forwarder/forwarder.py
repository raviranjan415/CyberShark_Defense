import argparse
import getpass
import logging
from logging.handlers import RotatingFileHandler
import os
import signal
import threading
import time
from typing import Any, Dict, List, Optional
from cybershark_forwarder.config import ForwarderConfig, resolve_windows_channels_for_profile
from cybershark_forwarder.buffer import DiskBoundedQueue
from cybershark_forwarder.client import ForwarderHTTPClient
from cybershark_forwarder.collectors.base import BaseCollector
from cybershark_forwarder.collectors.telemetry_generator import SecurityTelemetryCollector
from cybershark_forwarder.collectors.file_tailer import FileTailerCollector
from cybershark_forwarder.collectors.windows_event_collector import WindowsEventLogCollector
from cybershark_forwarder.collectors.linux_collector import LinuxSystemCollector
from cybershark_forwarder.collectors.snapshot_collector import SystemSnapshotCollector
from cybershark_forwarder.collectors.system_collector import SystemCollector


def _configure_forwarder_logging(buffer_dir: str) -> logging.Logger:
    logger = logging.getLogger("cybershark.forwarder")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    try:
        os.makedirs(buffer_dir, exist_ok=True)
        fh = RotatingFileHandler(
            os.path.join(buffer_dir, "forwarder.agent.log"),
            maxBytes=2 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    except Exception:
        pass
    return logger


class CyberSharkForwarder:
    """
    CyberShark Telemetry Forwarder Daemon.
    Collects real OS telemetry (Windows Event Log / Linux journald + log files),
    buffers to persistent storage during outages, and reliably delivers batches.
    Never creates an empty dummy file in production mode.
    """
    def __init__(self, config: ForwarderConfig):
        self.config = config
        self._stop_event = threading.Event()
        self.buffer = DiskBoundedQueue(
            buffer_dir=config.buffer_dir,
            max_events=config.max_buffer_events,
        )
        self.client = ForwarderHTTPClient(config, stop_event=self._stop_event)
        self.collectors: List[BaseCollector] = []

        if config.mode == "demo":
            self.collectors.append(SecurityTelemetryCollector(hostname=config.hostname))
            print("[Forwarder] Mode: DEMO (synthetic telemetry generator active).")
        else:
            extra = list(dict.fromkeys(config.extra_log_paths + ([config.log_file_path] if config.log_file_path else [])))
            if os.name == "nt":
                for path in extra:
                    self.collectors.append(FileTailerCollector(
                        path, "Windows/Custom Log", queue=self.buffer))
            if os.name == "nt":
                resolved_channels = resolve_windows_channels_for_profile(
                    config.collection_profile,
                    config.windows_channels,
                )
                self.collectors.append(
                    WindowsEventLogCollector(
                        channels=resolved_channels,
                        bookmark_file=os.path.join(config.buffer_dir, "win_bookmarks.json"),
                        auto_discover_channels=True,
                        queue=self.buffer,
                    )
                )
            else:
                self.collectors.append(
                    LinuxSystemCollector(
                        log_paths=list(dict.fromkeys(config.linux_log_paths + extra)),
                        queue=self.buffer, collect_journal=config.collect_journal,
                        cursor_file=os.path.join(config.buffer_dir, "journald.cursor"),
                    )
                )
            self.collectors.append(
                SystemSnapshotCollector(hostname=config.hostname, interval_seconds=60.0)
            )
            print(f"[Forwarder] Mode: PRODUCTION ({len(self.collectors)} real OS collector(s) active).")

        self.logger = _configure_forwarder_logging(config.buffer_dir)
        self.running = False
        self._heartbeat_thread: Optional[threading.Thread] = None
        self.last_heartbeat = 0.0
        self.last_heartbeat_attempt = 0.0
        self.last_collected_at: Optional[str] = None
        self.started_at = time.time()
        self.loop_errors: Dict[str, str] = {}
        self.last_delivery_error: Optional[str] = None
        self._state_lock = threading.RLock()
        self.source_stats = {}

    def collect_once(self) -> List[dict]:
        collected: List[dict] = []
        for c in self.collectors:
            cname = c.__class__.__name__
            try:
                if not self.buffer.available():
                    break
                items = c.collect()
                if items:
                    collected.extend(items)
                    with self._state_lock:
                        for item in items:
                            if item.get("timestamp"):
                                self.last_collected_at = str(item.get("timestamp"))
                            source = str(item.get("source") or cname)[:150]
                            if source not in self.source_stats and len(self.source_stats) >= 128:
                                source = "Other sources"
                            stat = self.source_stats.setdefault(source, {"count":0,"last":None})
                            stat["count"] += 1
                            stat["last"] = item.get("timestamp")
                    if getattr(c, "queue", None) is None:
                        for event in items:
                            self.buffer.enqueue(event)
                with self._state_lock:
                    self.loop_errors.pop(cname, None)
            except Exception as exc:
                err_msg = f"Collector failure: {exc}"
                with self._state_lock:
                    self.loop_errors[cname] = err_msg
                self.logger.error("[Forwarder] Collector %s raised error (continuing cleanly): %s", cname, exc, exc_info=True)
        return collected

    def _build_heartbeat_metrics(self) -> dict:
        metrics = SystemCollector.get_metrics()
        with self._state_lock:
            errors: Dict[str, str] = dict(self.loop_errors)
            delivery_err = self.last_delivery_error
            sources = {k:dict(v) for k,v in self.source_stats.items()}
        collector_status: Dict[str, Any] = {"sourceStats":sources}
        for c in self.collectors:
            cname = c.__class__.__name__
            if getattr(c, "collection_errors", None):
                errors.update(c.collection_errors)
            if hasattr(c, "get_channel_status"):
                try:
                    ch_st = c.get_channel_status()
                    collector_status[cname] = ch_st
                    collector_status["activeChannels"] = ch_st.get("activeChannels", [])
                except Exception as exc:
                    collector_status[cname] = {"error": str(exc)}
            elif hasattr(c, "get_collector_status"):
                try:
                    collector_status[cname] = c.get_collector_status()
                except Exception as exc:
                    collector_status[cname] = {"error": str(exc)}
            else:
                collector_status[cname] = {"status": "error" if cname in errors else "active"}

        if delivery_err:
            errors["delivery"] = delivery_err

        last_err_text = None
        if errors:
            k, v = next(iter(errors.items()))
            last_err_text = f"{k}: {v}"

        try:
            os_user = getpass.getuser()
        except Exception:
            os_user = None

        collected = self.buffer.collected_count
        delivered = self.buffer.delivered_count
        dropped = self.buffer.dropped_count
        pending = self.buffer.get_pending_count()
        buf_util = self.buffer.get_buffer_utilization()

        metrics.update({
            "eventsCollected": collected,
            "eventsDelivered": delivered,
            "eventsFailed": dropped,
            "pendingEvents": pending,
            "events_collected": collected,
            "events_sent": delivered,
            "events_buffered": pending,
            "bufferUtilization": buf_util,
            "uptimeSeconds": round(max(0.0, time.time() - self.started_at), 1),
            "osUser": os_user,
            "hostname": self.config.hostname,
            "lastError": last_err_text,
            "last_error": last_err_text,
            "lastCollectedAt": self.last_collected_at,
            "wireBytesSent": self.client.total_wire_bytes_sent,
            "rawBytesSent": self.client.total_raw_bytes_sent,
            "channelStatus": collector_status or None,
            "collectorStatus": collector_status or None,
            "collector_status": collector_status or None,
            "collectionErrors": errors,
        })
        return metrics

    def _send_one_heartbeat(self, raise_on_fail: bool = False) -> bool:
        self.last_heartbeat_attempt = time.time()
        metrics = self._build_heartbeat_metrics()
        hb_ok = self.client.send_heartbeat(metrics)
        if hb_ok:
            self.last_heartbeat = time.time()
            self.logger.info(
                "[Heartbeat] OK (%s) | collected=%d sent=%d buffered=%d util=%.1f%% last_error=%s",
                self.config.forwarder_id,
                metrics["events_collected"],
                metrics["events_sent"],
                metrics["events_buffered"],
                metrics["bufferUtilization"],
                metrics["last_error"] or "none",
            )
            return True
        err_msg = self.client.last_error or "Authenticated heartbeat failed"
        self.logger.error(
            "[Heartbeat] FAILED (http=%s): %s | buffered=%d",
            self.client.last_status_code,
            err_msg,
            metrics["events_buffered"],
        )
        if raise_on_fail:
            raise RuntimeError(err_msg)
        return False

    def _heartbeat_loop(self):
        """Dedicated non-blocking heartbeat thread decoupled from log collection and batch retries."""
        self.logger.info("[Forwarder] Dedicated heartbeat thread started (interval=%.1fs).", self.config.heartbeat_interval_seconds)
        while self.running and not self._stop_event.is_set():
            try:
                if self.config.forwarder_id and self.config.secret_token:
                    ok = self._send_one_heartbeat(raise_on_fail=False)
                    wait_secs = self.config.heartbeat_interval_seconds if ok else min(5.0, self.config.heartbeat_interval_seconds)
                else:
                    wait_secs = 2.0
            except Exception as exc:
                self.logger.error("[HeartbeatThread] Unexpected heartbeat error (staying alive): %s", exc, exc_info=True)
                wait_secs = min(5.0, self.config.heartbeat_interval_seconds)
            self._stop_event.wait(wait_secs)
        self.logger.info("[Forwarder] Dedicated heartbeat thread exited.")

    def start(self, run_once: bool = False):
        self.running = True
        self._stop_event.clear()
        self.started_at = time.time()
        self.logger.info(
            "Starting CyberShark Forwarder v%s on %s (server=%s, profile=%s, sqlite_buffer=%s)",
            self.config.version,
            self.config.hostname,
            self.config.server_url,
            self.config.collection_profile,
            self.buffer.db_path,
        )

        enrolled = self.client.enroll()
        if run_once and not enrolled:
            raise RuntimeError(self.client.last_error or "Forwarder enrollment failed")

        for c in self.collectors:
            try:
                c.start()
            except Exception as exc:
                self.logger.error("[Forwarder] Collector %s start error: %s", c.__class__.__name__, exc)

        if not run_once:
            self._heartbeat_thread = threading.Thread(
                target=self._heartbeat_loop,
                name="CyberSharkHeartbeatThread",
                daemon=True,
            )
            self._heartbeat_thread.start()

        while self.running and not self._stop_event.is_set():
            try:
                before_count = self.buffer.collected_count
                paused = self.client.credential_state in ("REVOKED_OR_SUSPENDED", "AUTH_FAILED", "UNREGISTERED", "ENROLLMENT_REJECTED")
                new_events = self.collect_once() if not paused and self.buffer.available() else []
                enqueued_now = self.buffer.collected_count - before_count
                if enqueued_now > 0 or new_events:
                    self.logger.info(
                        "[Collector] Collected %d events (queued=%d, pending_buffer=%d).",
                        len(new_events),
                        enqueued_now,
                        self.buffer.get_pending_count(),
                    )

                if not self.config.forwarder_id:
                    if self.config.enrollment_token:
                        self.client.enroll()
                    elif os.path.exists(self.config.state_file) and self.client.credential_state == "UNINITIALIZED":
                        self.client.enroll()

                if self.config.forwarder_id and self.client.credential_state not in ("REVOKED_OR_SUSPENDED", "AUTH_FAILED", "UNREGISTERED"):
                    for _ in range(10):
                        if self._stop_event.is_set():
                            break
                        batch = self.buffer.get_batch(
                            batch_size=self.config.batch_size,
                            max_bytes=getattr(self.config, "max_batch_bytes", 1024 * 1024),
                        )
                        if not batch:
                            break
                        success = self.client.send_events(batch)
                        if success:
                            self.buffer.acknowledge_batch(len(batch))
                            with self._state_lock:
                                self.last_delivery_error = None
                            self.logger.info(
                                "[Ingest] Flushed batch of %d event(s) (total_sent=%d, pending_buffer=%d).",
                                len(batch),
                                self.buffer.delivered_count,
                                self.buffer.get_pending_count(),
                            )
                        else:
                            err_msg = self.client.last_error or "Event ingestion failed"
                            with self._state_lock:
                                self.last_delivery_error = f"HTTP {self.client.last_status_code}: {err_msg}" if self.client.last_status_code else err_msg
                            self.logger.error(
                                "[Ingest] Batch delivery FAILED (status=%s, pending_buffer=%d): %s",
                                self.client.last_status_code,
                                self.buffer.get_pending_count(),
                                err_msg,
                            )
                            if run_once:
                                raise RuntimeError(err_msg)
                            break

                if run_once:
                    self._send_one_heartbeat(raise_on_fail=True)
                    break
            except Exception as exc:
                if run_once:
                    raise
                with self._state_lock:
                    self.loop_errors["main_loop"] = str(exc)
                self.logger.error("[Forwarder] Unexpected loop error (daemon staying alive): %s", exc, exc_info=True)

            sleep_secs = self.config.flush_interval_seconds
            if self.client.credential_state in ("REVOKED_OR_SUSPENDED", "UNREGISTERED", "AUTH_FAILED"):
                sleep_secs = max(sleep_secs, 10.0)
            self._stop_event.wait(sleep_secs)

        self._stop_event.set()
        if self._heartbeat_thread and self._heartbeat_thread.is_alive():
            self._heartbeat_thread.join(timeout=3.0)
        for c in self.collectors:
            try:
                c.stop()
            except Exception:
                pass
        self.client.close()
        self.buffer.close()
        self.logger.info("[Forwarder] Forwarder stopped gracefully.")

    def stop(self):
        self.running = False
        self._stop_event.set()


def main():
    parser = argparse.ArgumentParser(description="CyberShark Security Telemetry Forwarder")
    parser.add_argument("--server", type=str, default=os.getenv("CYBERSHARK_SERVER", "http://localhost:8080"), help="CyberShark Receiver URL")
    parser.add_argument("--token", type=str, default=os.getenv("ENROLLMENT_TOKEN", ""), help="One-time Enrollment Token")
    parser.add_argument("--buffer-dir", type=str, default=os.getenv("BUFFER_DIR", "./forwarder_buffer"), help="Buffer directory")
    parser.add_argument("--state-file", type=str, default=os.getenv("STATE_FILE", ""), help="State JSON file path")
    parser.add_argument("--mode", type=str, default="production", choices=["production", "development", "demo"], help="Operational mode")
    parser.add_argument("--profile", type=str, default="basic", choices=["basic", "auth", "advanced_edr", "server_security", "custom"], help="Collection profile")
    parser.add_argument("--file", action="append", default=[], help="Repeat to collect additional log files")
    parser.add_argument("--once", action="store_true", help="Run single collection and flush cycle then exit")
    args = parser.parse_args()

    resolved_state_file = args.state_file.strip() if args.state_file.strip() else os.path.join(args.buffer_dir, "forwarder_state.json")

    config = ForwarderConfig(
        server_url=args.server,
        enrollment_token=args.token,
        buffer_dir=args.buffer_dir,
        state_file=resolved_state_file,
        mode=args.mode,
        collection_profile=args.profile,
        extra_log_paths=ForwarderConfig().extra_log_paths + args.file,
    )

    forwarder = CyberSharkForwarder(config)

    def handle_sig(sig, frame):
        print("\n[Forwarder] Shutdown signal received.")
        forwarder.stop()

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    forwarder.start(run_once=args.once)


if __name__ == "__main__":
    main()
