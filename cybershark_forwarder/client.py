import json
import os
import random
import stat
import time
import httpx
from typing import Dict, Any, List
from cybershark_forwarder.config import ForwarderConfig, detect_local_ip


class ForwarderHTTPClient:
    """
    Secure HTTP/TLS Client for CyberShark Forwarder.
    Handles fail-closed enrollment, protected credential storage, health heartbeats,
    and reliable batch event delivery with exponential backoff.
    """
    def __init__(self, config: ForwarderConfig):
        self.config = config
        verify_opt = config.tls_ca_bundle if config.tls_ca_bundle else config.tls_verify
        self.client = httpx.Client(timeout=10.0, verify=verify_opt)
        self.backoff_seconds = 1.0
        self.max_backoff = getattr(config, "max_backoff_seconds", 60.0)
        self.last_error: str | None = None

    def _secure_state_file(self, path: str):
        """Restrict state file permissions to owner read/write where supported by OS."""
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        except Exception:
            pass

    def enroll(self) -> bool:
        """
        Enroll or re-enroll forwarder with receiver gateway.
        If a fresh enrollment_token is explicitly provided, always enroll/re-enroll with it
        so revoked endpoints can cleanly obtain fresh credentials instead of reusing stale state.
        """
        if not self.config.enrollment_token and os.path.exists(self.config.state_file):
            try:
                with open(self.config.state_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.config.forwarder_id = data.get("forwarder_id", "")
                    self.config.secret_token = data.get("secret_token", "")
                    if self.config.forwarder_id and self.config.secret_token:
                        self._secure_state_file(self.config.state_file)
                        return True
            except Exception as exc:
                self.last_error = f"Failed reading state file: {exc}"

        if not self.config.enrollment_token:
            self.last_error = "ENROLLMENT_TOKEN is required for first-time forwarder enrollment."
            print(f"[Client] Enrollment blocked: {self.last_error}")
            return False

        url = f"{self.config.server_url}/api/v1/forwarders/enroll"
        payload = {
            "enrollmentToken": self.config.enrollment_token,
            "hostname": self.config.hostname,
            "ipAddress": self.config.ip_address or detect_local_ip(),
            "osType": self.config.os_type,
            "version": self.config.version,
        }

        try:
            resp = self.client.post(url, json=payload)
            if resp.status_code == 200:
                data = resp.json()
                self.config.forwarder_id = data["forwarderId"]
                self.config.secret_token = data["secretToken"]

                os.makedirs(os.path.dirname(os.path.abspath(self.config.state_file)), exist_ok=True)
                with open(self.config.state_file, "w", encoding="utf-8") as f:
                    json.dump({
                        "forwarder_id": self.config.forwarder_id,
                        "secret_token": self.config.secret_token,
                        "hostname": self.config.hostname,
                    }, f)
                self._secure_state_file(self.config.state_file)
                self.last_error = None
                return True
            else:
                self.last_error = f"Enrollment rejected ({resp.status_code}): {resp.text}"
                return False
        except Exception as e:
            self.last_error = f"Cannot reach receiver gateway at {url}: {e}"
            return False

    def send_heartbeat(self, metrics: Dict[str, Any]) -> bool:
        if not self.config.forwarder_id or not self.config.secret_token:
            return False

        url = f"{self.config.server_url}/api/v1/forwarders/heartbeat"
        headers = {"Authorization": f"Bearer {self.config.secret_token}"}
        payload = {
            "forwarderId": self.config.forwarder_id,
            **metrics,
        }

        try:
            resp = self.client.post(url, json=payload, headers=headers)
            if resp.status_code != 200:
                self.last_error = f"Heartbeat rejected ({resp.status_code})"
                return False
            return True
        except Exception as exc:
            self.last_error = f"Heartbeat error: {exc}"
            return False

    def send_events(self, events: List[Dict[str, Any]]) -> bool:
        if not self.config.forwarder_id or not self.config.secret_token or not events:
            return False

        url = f"{self.config.server_url}/api/v1/forwarders/{self.config.forwarder_id}/events"
        headers = {
            "Authorization": f"Bearer {self.config.secret_token}",
            "Content-Type": "application/json",
        }
        try:
            resp = self.client.post(url, json={"events": events}, headers=headers)
            if resp.status_code == 200:
                self.backoff_seconds = 1.0
                self.last_error = None
                return True
            else:
                self.last_error = f"Ingestion rejected ({resp.status_code}): {resp.text}"
                self._apply_backoff()
                return False
        except Exception as e:
            self.last_error = f"Ingestion delivery failure: {e}"
            self._apply_backoff()
            return False

    def _apply_backoff(self):
        jitter = random.uniform(0.8, 1.2)
        time.sleep(min(self.backoff_seconds * jitter, self.max_backoff))
        self.backoff_seconds = min(self.backoff_seconds * 1.5, self.max_backoff)
