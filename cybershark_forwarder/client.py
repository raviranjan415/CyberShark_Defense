import json
import logging
import os
import random
import stat
import time
import httpx
from typing import Dict, Any, List, Optional
from cybershark_forwarder.config import ForwarderConfig, detect_local_ip

logger = logging.getLogger("cybershark.forwarder.client")


class ForwarderHTTPClient:
    """
    Secure HTTP/TLS Client for CyberShark Forwarder.
    Handles fail-closed enrollment, protected credential storage, health heartbeats,
    automatic transport recovery, and reliable batch event delivery with exponential backoff.
    """
    def __init__(self, config: ForwarderConfig):
        self.config = config
        self._verify_opt = config.tls_ca_bundle if config.tls_ca_bundle else config.tls_verify
        self.client = self._build_client()
        self.backoff_seconds = 1.0
        self.max_backoff = getattr(config, "max_backoff_seconds", 60.0)
        self.last_error: Optional[str] = None
        self.last_status_code: Optional[int] = None
        self.credential_state: str = "UNINITIALIZED"

    def _build_client(self) -> httpx.Client:
        limits = httpx.Limits(max_connections=10, max_keepalive_connections=4, keepalive_expiry=20.0)
        return httpx.Client(timeout=httpx.Timeout(12.0, connect=6.0), verify=self._verify_opt, limits=limits)

    def _reset_client(self):
        # Preserve injected httpx.Client subclasses (e.g. FastAPI TestClient) in unit tests
        if type(self.client) is not httpx.Client:
            return
        try:
            self.client.close()
        except Exception:
            pass
        self.client = self._build_client()

    def close(self):
        if type(self.client) is httpx.Client:
            try:
                self.client.close()
            except Exception:
                pass

    def _secure_state_file(self, path: str):
        """Restrict state file permissions to owner read/write where supported by OS."""
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        except Exception:
            pass

    def verify_cached_identity(self) -> bool:
        """Check whether persisted forwarder_id / secret_token remain accepted by gateway."""
        if not self.config.forwarder_id or not self.config.secret_token:
            return False
        url = f"{self.config.server_url}/api/v1/forwarders/{self.config.forwarder_id}/self-status"
        headers = {"Authorization": f"Bearer {self.config.secret_token}"}
        try:
            resp = self.client.get(url, headers=headers)
            self.last_status_code = resp.status_code
            if resp.status_code == 200:
                self.credential_state = "ENROLLED"
                self.last_error = None
                return True
            if resp.status_code == 403:
                self.credential_state = "REVOKED_OR_SUSPENDED"
                self.last_error = f"Forwarder access denied ({resp.status_code}): {resp.text}"
                return False
            if resp.status_code in (401, 404):
                self.credential_state = "UNREGISTERED"
                self.last_error = f"Cached state invalid or unknown on server ({resp.status_code}): {resp.text}"
                logger.warning("[Client] %s", self.last_error)
                self.config.forwarder_id = ""
                self.config.secret_token = ""
                return False
            self.last_error = f"Self-status check returned HTTP {resp.status_code}"
            return True
        except httpx.TransportError as exc:
            # Gateway temporarily unreachable — keep cached identity so offline buffer queues safely
            self._reset_client()
            self.last_error = f"Gateway temporarily unreachable during startup check: {exc}"
            logger.warning("[Client] %s", self.last_error)
            self.credential_state = "OFFLINE_CACHED"
            return True
        except Exception as exc:
            self.last_error = f"Identity verification warning: {exc}"
            return True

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
                        return self.verify_cached_identity()
            except Exception as exc:
                self.last_error = f"Failed reading state file: {exc}"

        if not self.config.enrollment_token:
            self.credential_state = "UNREGISTERED"
            self.last_error = "ENROLLMENT_TOKEN is required for first-time forwarder enrollment."
            logger.warning("[Client] Enrollment blocked: %s", self.last_error)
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
            self.last_status_code = resp.status_code
            if resp.status_code == 200:
                data = resp.json()
                self.config.forwarder_id = data["forwarderId"]
                self.config.secret_token = data["secretToken"]
                # Clear consumed one-time token in memory
                self.config.enrollment_token = ""

                os.makedirs(os.path.dirname(os.path.abspath(self.config.state_file)), exist_ok=True)
                with open(self.config.state_file, "w", encoding="utf-8") as f:
                    json.dump({
                        "forwarder_id": self.config.forwarder_id,
                        "secret_token": self.config.secret_token,
                        "hostname": self.config.hostname,
                        "server_url": self.config.server_url,
                    }, f)
                self._secure_state_file(self.config.state_file)
                self.credential_state = "ENROLLED"
                self.last_error = None
                self.backoff_seconds = 1.0
                return True
            else:
                self.credential_state = "ENROLLMENT_REJECTED"
                self.last_error = f"Enrollment rejected ({resp.status_code}): {resp.text}"
                return False
        except httpx.TransportError as e:
            self._reset_client()
            self.last_error = f"Cannot reach receiver gateway at {url}: {e}"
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

        for attempt in range(2):
            try:
                resp = self.client.post(url, json=payload, headers=headers)
                self.last_status_code = resp.status_code
                if resp.status_code == 200:
                    self.credential_state = "ENROLLED"
                    self.backoff_seconds = 1.0
                    self.last_error = None
                    return True
                if resp.status_code == 403:
                    self.credential_state = "REVOKED_OR_SUSPENDED"
                    self.last_error = f"Heartbeat rejected ({resp.status_code}): {resp.text}"
                    return False
                if resp.status_code in (401, 404):
                    self.credential_state = "AUTH_FAILED" if resp.status_code == 401 else "UNREGISTERED"
                    self.last_error = f"Heartbeat auth/identity failed ({resp.status_code}): {resp.text}"
                    return False
                self.last_error = f"Heartbeat rejected ({resp.status_code})"
                return False
            except httpx.TransportError as exc:
                self._reset_client()
                self.last_error = f"Heartbeat transport error (attempt {attempt + 1}): {exc}"
                if attempt == 0:
                    time.sleep(0.5)
                    continue
                return False
            except Exception as exc:
                self.last_error = f"Heartbeat error: {exc}"
                return False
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
            self.last_status_code = resp.status_code
            if resp.status_code == 200:
                self.credential_state = "ENROLLED"
                self.backoff_seconds = 1.0
                self.last_error = None
                return True
            if resp.status_code == 403:
                self.credential_state = "REVOKED_OR_SUSPENDED"
            elif resp.status_code in (401, 404):
                self.credential_state = "AUTH_FAILED" if resp.status_code == 401 else "UNREGISTERED"
            self.last_error = f"Ingestion rejected ({resp.status_code}): {resp.text}"
            self._apply_backoff()
            return False
        except httpx.TransportError as e:
            self._reset_client()
            self.last_error = f"Ingestion transport failure: {e}"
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
