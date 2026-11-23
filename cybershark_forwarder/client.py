import json
import os
import time
import httpx
from typing import Dict, Any, List, Optional
from cybershark_forwarder.config import ForwarderConfig

class ForwarderHTTPClient:
    """
    Secure HTTP Client for CyberShark Forwarder.
    Handles enrollment, health heartbeats, and reliable batch event delivery
    with exponential backoff and jitter.
    """
    def __init__(self, config: ForwarderConfig):
        self.config = config
        self.client = httpx.Client(timeout=10.0)
        self.backoff_seconds = 1.0
        self.max_backoff = 30.0

    def enroll(self) -> bool:
        """Enroll forwarder with receiver gateway if not already registered."""
        # Check if already enrolled in state file
        if os.path.exists(self.config.state_file):
            try:
                with open(self.config.state_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.config.forwarder_id = data.get("forwarder_id", "")
                    self.config.secret_token = data.get("secret_token", "")
                    if self.config.forwarder_id and self.config.secret_token:
                        print(f"[Client] Loaded existing enrollment: {self.config.forwarder_id}")
                        return True
            except Exception:
                pass

        url = f"{self.config.server_url}/api/v1/forwarders/enroll"
        payload = {
            "enrollmentToken": self.config.enrollment_token,
            "hostname": self.config.hostname,
            "ipAddress": "10.10.4.112",
            "osType": self.config.os_type,
            "version": self.config.version,
        }

        try:
            resp = self.client.post(url, json=payload)
            if resp.status_code == 200:
                data = resp.json()
                self.config.forwarder_id = data["forwarderId"]
                self.config.secret_token = data["secretToken"]
                
                # Persist credentials to disk
                os.makedirs(os.path.dirname(self.config.state_file), exist_ok=True)
                with open(self.config.state_file, "w", encoding="utf-8") as f:
                    json.dump({
                        "forwarder_id": self.config.forwarder_id,
                        "secret_token": self.config.secret_token,
                        "hostname": self.config.hostname,
                    }, f)
                print(f"[Client] Successfully enrolled forwarder: {self.config.forwarder_id}")
                return True
            else:
                print(f"[Client] Enrollment failed: {resp.status_code} - {resp.text}")
                return False
        except Exception as e:
            print(f"[Client] Cannot reach receiver gateway at {url}: {e}")
            return False

    def send_heartbeat(self, metrics: Dict[str, Any]) -> bool:
        if not self.config.forwarder_id:
            return False

        url = f"{self.config.server_url}/api/v1/forwarders/heartbeat"
        headers = {"Authorization": f"Bearer {self.config.secret_token}"}
        payload = {
            "forwarderId": self.config.forwarder_id,
            **metrics
        }

        try:
            resp = self.client.post(url, json=payload, headers=headers)
            return resp.status_code == 200
        except Exception:
            return False

    def send_events(self, events: List[Dict[str, Any]]) -> bool:
        """Deliver batch of events to the receiver. Returns True on 200 OK."""
        if not self.config.forwarder_id or not events:
            return False

        url = f"{self.config.server_url}/api/v1/forwarders/{self.config.forwarder_id}/events"
        headers = {
            "Authorization": f"Bearer {self.config.secret_token}",
            "Content-Type": "application/json",
        }
        payload = {
            "events": events
        }

        try:
            resp = self.client.post(url, json=payload, headers=headers)
            if resp.status_code == 200:
                self.backoff_seconds = 1.0  # Reset backoff on success
                return True
            else:
                print(f"[Client] Ingestion rejected with status {resp.status_code}: {resp.text}")
                self._apply_backoff()
                return False
        except Exception as e:
            print(f"[Client] Ingestion delivery failure: {e}")
            self._apply_backoff()
            return False

    def _apply_backoff(self):
        time.sleep(self.backoff_seconds)
        self.backoff_seconds = min(self.backoff_seconds * 1.5, self.max_backoff)
