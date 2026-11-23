import argparse
import os
import signal
import sys
import time
from typing import List
from cybershark_forwarder.config import ForwarderConfig
from cybershark_forwarder.buffer import DiskBoundedQueue
from cybershark_forwarder.client import ForwarderHTTPClient
from cybershark_forwarder.collectors.telemetry_generator import SecurityTelemetryCollector
from cybershark_forwarder.collectors.file_tailer import FileTailerCollector
from cybershark_forwarder.collectors.system_collector import SystemCollector

class CyberSharkForwarder:
    """
    CyberShark Telemetry Forwarder Daemon.
    Collects real endpoint telemetry, buffers to persistent storage during outages,
    and reliably delivers batches to the CyberShark Receiver.
    """
    def __init__(self, config: ForwarderConfig):
        self.config = config
        self.buffer = DiskBoundedQueue(
            buffer_dir=config.buffer_dir,
            max_events=config.max_buffer_events,
        )
        self.client = ForwarderHTTPClient(config)
        
        # Zero-mock policy: only use synthetic generator if explicitly running in demo mode
        if config.mode == "demo":
            self.telemetry_collector = SecurityTelemetryCollector(hostname=config.hostname)
            print("[Forwarder] Warning: Running in DEMO mode with synthetic telemetry generator.")
        else:
            log_target = config.log_file_path or "./data/forwarder_input.log"
            os.makedirs(os.path.dirname(log_target), exist_ok=True)
            if not os.path.exists(log_target):
                with open(log_target, "a", encoding="utf-8") as f:
                    pass
            self.telemetry_collector = FileTailerCollector(
                file_path=log_target,
                source_name=f"{config.os_type} Host Telemetry",
            )
            print(f"[Forwarder] Mode: PRODUCTION. Tailing real host logs at: {log_target}")
        
        self.running = False
        self.last_heartbeat = 0.0

    def start(self, run_once: bool = False):
        self.running = True
        print(f"[Forwarder] Starting CyberShark Forwarder v{self.config.version} on {self.config.hostname}")
        print(f"[Forwarder] Target Receiver: {self.config.server_url}")

        # Attempt initial enrollment
        self.client.enroll()

        while self.running:
            # 1. Collect Telemetry
            new_events = self.telemetry_collector.collect()
            for ev in new_events:
                self.buffer.enqueue(ev)

            # 2. Check Enrollment if missing
            if not self.config.forwarder_id:
                self.client.enroll()

            # 3. Flush Buffered Events
            if self.config.forwarder_id:
                batch = self.buffer.get_batch(batch_size=self.config.batch_size)
                if batch:
                    success = self.client.send_events(batch)
                    if success:
                        self.buffer.acknowledge_batch(len(batch))

            # 4. Heartbeat Pulse
            now = time.time()
            if now - self.last_heartbeat > self.config.heartbeat_interval_seconds:
                metrics = SystemCollector.get_metrics()
                metrics.update({
                    "eventsCollected": self.buffer.collected_count,
                    "eventsDelivered": self.buffer.delivered_count,
                    "eventsFailed": self.buffer.dropped_count,
                    "pendingEvents": self.buffer.get_pending_count(),
                    "bufferUtilization": self.buffer.get_buffer_utilization(),
                })
                self.client.send_heartbeat(metrics)
                self.last_heartbeat = now

            if run_once:
                break

            time.sleep(self.config.flush_interval_seconds)

        print("[Forwarder] Forwarder stopped gracefully.")

    def stop(self):
        self.running = False

def main():
    parser = argparse.ArgumentParser(description="CyberShark Security Telemetry Forwarder")
    parser.add_argument("--server", type=str, default="http://localhost:8080", help="CyberShark Receiver URL")
    parser.add_argument("--token", type=str, default="CYBERSHARK-ENROLL-SECRET-2026", help="Enrollment token")
    parser.add_argument("--buffer-dir", type=str, default="./forwarder_buffer", help="Buffer directory")
    parser.add_argument("--mode", type=str, default="production", choices=["production", "development", "demo"], help="Operational mode")
    parser.add_argument("--file", type=str, default=None, help="Target log file to tail")
    parser.add_argument("--once", action="store_true", help="Run single collection and flush cycle then exit")
    args = parser.parse_args()

    config = ForwarderConfig(
        server_url=args.server,
        enrollment_token=args.token,
        buffer_dir=args.buffer_dir,
        mode=args.mode,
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
