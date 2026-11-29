import argparse
import getpass
import logging
from logging.handlers import RotatingFileHandler
import os
import signal
import time
from typing import Dict, List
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
        self.buffer = DiskBoundedQueue(
            buffer_dir=config.buffer_dir,
            max_events=config.max_buffer_events,
        )
        self.client = ForwarderHTTPClient(config)
        self.collectors: List[BaseCollector] = []

        if config.mode == "demo":
            self.collectors.append(SecurityTelemetryCollector(hostname=config.hostname))
            print("[Forwarder] Mode: DEMO (synthetic telemetry generator active).")
        else:
            if config.log_file_path:
                self.collectors.append(
                    FileTailerCollector(
                        file_path=config.log_file_path,
                        source_name=f"{config.os_type} Custom Log",
                    )
                )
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
                    )
                )
            else:
                self.collectors.append(
                    LinuxSystemCollector(
                        log_paths=config.linux_log_paths,
                        cursor_file=os.path.join(config.buffer_dir, "journald.cursor"),
                    )
                )
            self.collectors.append(
                SystemSnapshotCollector(hostname=config.hostname, interval_seconds=60.0)
            )
            print(f"[Forwarder] Mode: PRODUCTION ({len(self.collectors)} real OS collector(s) active).")

        self.logger = _configure_forwarder_logging(config.buffer_dir)
        self.running = False
        self.last_heartbeat = 0.0
        self.last_heartbeat_attempt = 0.0
        self.started_at = time.time()
        self.loop_errors: Dict[str, str] = {}

    def collect_once(self) -> List[dict]:
        collected: List[dict] = []
        for c in self.collectors:
            cname = c.__class__.__name__
            try:
                items = c.collect()
                if items:
                    collected.extend(items)
                self.loop_errors.pop(cname, None)
            except Exception as exc:
                self.loop_errors[cname] = f"Collector failure: {exc}"
                self.logger.exception("[Forwarder] Collector %s raised error (continuing cleanly): %s", cname, exc)
        return collected

    def _build_heartbeat_metrics(self) -> dict:
        metrics = SystemCollector.get_metrics()
        errors: Dict[str, str] = dict(self.loop_errors)
        channel_status: Dict[str, object] = {}
        for c in self.collectors:
            if getattr(c, "collection_errors", None):
                errors.update(c.collection_errors)
            if hasattr(c, "get_channel_status"):
                try:
                    channel_status = c.get_channel_status()
                except Exception:
                    pass
        try:
            os_user = getpass.getuser()
        except Exception:
            os_user = None
        metrics.update({
            "eventsCollected": self.buffer.collected_count,
            "eventsDelivered": self.buffer.delivered_count,
            "eventsFailed": self.buffer.dropped_count,
            "pendingEvents": self.buffer.get_pending_count(),
            "bufferUtilization": self.buffer.get_buffer_utilization(),
            "uptimeSeconds": round(max(0.0, time.time() - self.started_at), 1),
            "osUser": os_user,
            "hostname": self.config.hostname,
            "channelStatus": channel_status or None,
            "collectionErrors": errors,
        })
        return metrics

    def start(self, run_once: bool = False):
        self.running = True
        self.started_at = time.time()
        self.logger.info(
            "Starting CyberShark Forwarder v%s on %s (server=%s, profile=%s)",
            self.config.version,
            self.config.hostname,
            self.config.server_url,
            self.config.collection_profile,
        )

        enrolled = self.client.enroll()
        if run_once and not enrolled:
            raise RuntimeError(self.client.last_error or "Forwarder enrollment failed")

        while self.running:
            try:
                new_events = self.collect_once()
                for ev in new_events:
                    self.buffer.enqueue(ev)

                if not self.config.forwarder_id:
                    if self.config.enrollment_token:
                        self.client.enroll()
                    elif os.path.exists(self.config.state_file) and self.client.credential_state == "UNINITIALIZED":
                        self.client.enroll()

                if self.config.forwarder_id and self.client.credential_state != "REVOKED_OR_SUSPENDED":
                    # Drain queued batches promptly (up to 10 batches per tick)
                    for _ in range(10):
                        batch = self.buffer.get_batch(batch_size=self.config.batch_size)
                        if not batch:
                            break
                        success = self.client.send_events(batch)
                        if success:
                            self.buffer.acknowledge_batch(len(batch))
                        else:
                            if run_once:
                                raise RuntimeError(self.client.last_error or "Event ingestion failed")
                            if self.client.last_status_code in (401, 403, 404):
                                self.logger.warning(
                                    "[Forwarder] Delivery stopped (%s): %s",
                                    self.client.last_status_code,
                                    self.client.last_error,
                                )
                            break

                now = time.time()
                hb_due = (now - self.last_heartbeat) >= self.config.heartbeat_interval_seconds
                retry_due = (now - self.last_heartbeat_attempt) >= min(5.0, self.config.heartbeat_interval_seconds)
                if hb_due and retry_due:
                    self.last_heartbeat_attempt = now
                    metrics = self._build_heartbeat_metrics()
                    hb_ok = self.client.send_heartbeat(metrics)
                    if hb_ok:
                        self.last_heartbeat = time.time()
                    else:
                        if run_once:
                            raise RuntimeError(self.client.last_error or "Authenticated heartbeat failed")
                        self.logger.warning(
                            "[Forwarder] Heartbeat delivery failed (will retry rapidly): %s",
                            self.client.last_error,
                        )
            except Exception as exc:
                if run_once:
                    raise
                self.loop_errors["main_loop"] = str(exc)
                self.logger.exception("[Forwarder] Unexpected loop error (daemon staying alive): %s", exc)

            if run_once:
                break

            sleep_secs = self.config.flush_interval_seconds
            if self.client.credential_state in ("REVOKED_OR_SUSPENDED", "UNREGISTERED", "AUTH_FAILED"):
                sleep_secs = max(sleep_secs, 10.0)
            time.sleep(sleep_secs)

        for c in self.collectors:
            try:
                c.stop()
            except Exception:
                pass
        self.client.close()
        self.logger.info("[Forwarder] Forwarder stopped gracefully.")

    def stop(self):
        self.running = False


def main():
    parser = argparse.ArgumentParser(description="CyberShark Security Telemetry Forwarder")
    parser.add_argument("--server", type=str, default=os.getenv("CYBERSHARK_SERVER", "http://localhost:8080"), help="CyberShark Receiver URL")
    parser.add_argument("--token", type=str, default=os.getenv("ENROLLMENT_TOKEN", ""), help="One-time Enrollment Token")
    parser.add_argument("--buffer-dir", type=str, default=os.getenv("BUFFER_DIR", "./forwarder_buffer"), help="Buffer directory")
    parser.add_argument("--state-file", type=str, default=os.getenv("STATE_FILE", ""), help="State JSON file path")
    parser.add_argument("--mode", type=str, default="production", choices=["production", "development", "demo"], help="Operational mode")
    parser.add_argument("--profile", type=str, default="basic", choices=["basic", "auth", "advanced_edr", "server_security", "custom"], help="Collection profile")
    parser.add_argument("--file", type=str, default=None, help="Optional explicit log file to tail")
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
        log_file_path=args.file,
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
