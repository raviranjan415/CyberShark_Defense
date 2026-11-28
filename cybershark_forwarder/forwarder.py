import argparse
import os
import signal
from typing import List
from cybershark_forwarder.config import ForwarderConfig
from cybershark_forwarder.buffer import DiskBoundedQueue
from cybershark_forwarder.client import ForwarderHTTPClient
from cybershark_forwarder.collectors.base import BaseCollector
from cybershark_forwarder.collectors.telemetry_generator import SecurityTelemetryCollector
from cybershark_forwarder.collectors.file_tailer import FileTailerCollector
from cybershark_forwarder.collectors.windows_event_collector import WindowsEventLogCollector
from cybershark_forwarder.collectors.linux_collector import LinuxSystemCollector
from cybershark_forwarder.collectors.system_collector import SystemCollector
import time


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
                self.collectors.append(
                    WindowsEventLogCollector(
                        channels=config.windows_channels,
                        bookmark_file=os.path.join(config.buffer_dir, "win_bookmarks.json"),
                    )
                )
            else:
                self.collectors.append(
                    LinuxSystemCollector(
                        log_paths=config.linux_log_paths,
                        cursor_file=os.path.join(config.buffer_dir, "journald.cursor"),
                    )
                )
            print(f"[Forwarder] Mode: PRODUCTION ({len(self.collectors)} real OS collector(s) active).")

        self.running = False
        self.last_heartbeat = 0.0

    def collect_once(self) -> List[dict]:
        collected = []
        for c in self.collectors:
            collected.extend(c.collect())
        return collected

    def start(self, run_once: bool = False):
        self.running = True
        print(f"[Forwarder] Starting CyberShark Forwarder v{self.config.version} on {self.config.hostname}")
        print(f"[Forwarder] Target Receiver: {self.config.server_url}")

        enrolled = self.client.enroll()
        if run_once and not enrolled:
            raise RuntimeError(self.client.last_error or "Forwarder enrollment failed")

        while self.running:
            new_events = self.collect_once()
            for ev in new_events:
                self.buffer.enqueue(ev)

            if not self.config.forwarder_id:
                self.client.enroll()

            if self.config.forwarder_id:
                batch = self.buffer.get_batch(batch_size=self.config.batch_size)
                if batch:
                    success = self.client.send_events(batch)
                    if success:
                        self.buffer.acknowledge_batch(len(batch))
                    elif run_once:
                        raise RuntimeError(self.client.last_error or "Event ingestion failed")

            now = time.time()
            if now - self.last_heartbeat > self.config.heartbeat_interval_seconds:
                metrics = SystemCollector.get_metrics()
                errors = {}
                for c in self.collectors:
                    if getattr(c, "collection_errors", None):
                        errors.update(c.collection_errors)
                metrics.update({
                    "eventsCollected": self.buffer.collected_count,
                    "eventsDelivered": self.buffer.delivered_count,
                    "eventsFailed": self.buffer.dropped_count,
                    "pendingEvents": self.buffer.get_pending_count(),
                    "bufferUtilization": self.buffer.get_buffer_utilization(),
                    "collectionErrors": errors,
                })
                hb_ok = self.client.send_heartbeat(metrics)
                if run_once and not hb_ok:
                    raise RuntimeError(self.client.last_error or "Authenticated heartbeat failed")
                self.last_heartbeat = now

            if run_once:
                break

            time.sleep(self.config.flush_interval_seconds)

        for c in self.collectors:
            c.stop()
        print("[Forwarder] Forwarder stopped gracefully.")

    def stop(self):
        self.running = False


def main():
    parser = argparse.ArgumentParser(description="CyberShark Security Telemetry Forwarder")
    parser.add_argument("--server", type=str, default=os.getenv("CYBERSHARK_SERVER", "http://localhost:8080"), help="CyberShark Receiver URL")
    parser.add_argument("--token", type=str, default=os.getenv("ENROLLMENT_TOKEN", ""), help="One-time Enrollment Token")
    parser.add_argument("--buffer-dir", type=str, default="./forwarder_buffer", help="Buffer directory")
    parser.add_argument("--mode", type=str, default="production", choices=["production", "development", "demo"], help="Operational mode")
    parser.add_argument("--profile", type=str, default="basic", choices=["basic", "auth", "advanced_edr", "server_security", "custom"], help="Collection profile")
    parser.add_argument("--file", type=str, default=None, help="Optional explicit log file to tail")
    parser.add_argument("--once", action="store_true", help="Run single collection and flush cycle then exit")
    args = parser.parse_args()

    config = ForwarderConfig(
        server_url=args.server,
        enrollment_token=args.token,
        buffer_dir=args.buffer_dir,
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
