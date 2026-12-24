import gzip
import json
import hashlib
import uuid
import logging
import os
import random
import stat
import threading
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
    def __init__(self, config: ForwarderConfig, stop_event: Optional[threading.Event] = None):
        self.config = config
        self._verify_opt = config.tls_ca_bundle if config.tls_ca_bundle else config.tls_verify
        self.client = self._build_client()
        self._hb_client = self._build_client()
        self._stop_event = stop_event
        self.backoff_seconds = 1.0
        self.max_backoff = getattr(config, "max_backoff_seconds", 60.0)
        self.last_error: Optional[str] = None
        self.last_status_code: Optional[int] = None
        self.credential_state: str = "UNINITIALIZED"
        self.last_raw_bytes: int = 0
        self.last_wire_bytes: int = 0
        self.total_raw_bytes_sent: int = 0
        self.total_wire_bytes_sent: int = 0
        self.last_trace_id: Optional[str] = None

    def _build_client(self) -> httpx.Client:
        limits = httpx.Limits(max_connections=10, max_keepalive_connections=4, keepalive_expiry=20.0)
        return httpx.Client(timeout=httpx.Timeout(12.0, connect=6.0), verify=self._verify_opt, limits=limits)

    def _reset_client(self):
        # HTTPX discards failed connections. Closing the shared pool here would
        # also abort an in-flight heartbeat on the other thread.
        pass

    def close(self):
        for cl in (self.client, self._hb_client):
            if type(cl) is httpx.Client:
                try:
                    cl.close()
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
                    if data.get("server_url", self.config.server_url).rstrip("/") != self.config.server_url.rstrip("/"):
                        self.credential_state = "AUTH_FAILED"
                        self.last_error = "Receiver changed. Re-enroll with a fresh one-time token."
                        return False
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

        # New installations persist identity before contacting the gateway. Older
        # installations retain legacy enrollment compatibility using their existing state.
        instance_path = os.path.join(self.config.buffer_dir, "installation_id")
        instance_id = None
        if os.path.exists(instance_path):
            with open(instance_path, encoding="utf-8") as f:
                instance_id = f.read().strip()
        elif not os.path.exists(self.config.state_file):
            os.makedirs(self.config.buffer_dir, exist_ok=True)
            instance_id = uuid.uuid4().hex
            fd = os.open(instance_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(instance_id)
                f.flush()
                os.fsync(f.fileno())
        url = f"{self.config.server_url}/api/v1/forwarders/enroll"
        payload = {
            "enrollmentToken": self.config.enrollment_token,
            "hostname": self.config.hostname,
            "ipAddress": self.config.ip_address or detect_local_ip(),
            "osType": self.config.os_type,
            "version": self.config.version,
            "instanceId": instance_id,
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
                temp = self.config.state_file + ".new"
                fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump({
                        "forwarder_id": self.config.forwarder_id,
                        "secret_token": self.config.secret_token,
                        "hostname": self.config.hostname,
                        "server_url": self.config.server_url,
                    }, f)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(temp, self.config.state_file)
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
            "agentVersion": self.config.version,
            **metrics,
        }

        # Preserve test mock compatibility when tests assign http_client.client = TestClient(app)
        hb_transport = self._hb_client if type(self.client) is httpx.Client else self.client
        for attempt in range(2):
            try:
                resp = hb_transport.post(url, json=payload, headers=headers)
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
        trace_id = f"TRC-{uuid.uuid4().hex[:12]}"
        self.last_trace_id = trace_id
        # The queue assigns IDs before persistence. Direct callers without an ID
        # receive a stable ID for this invocation.
        for event in events:
            event.setdefault("id", uuid.uuid4().hex)
        batch_id = hashlib.sha256(json.dumps([e["id"] for e in events]).encode()).hexdigest()
        raw_body = json.dumps(
            {"events": events, "deliveryProtocol": 2, "batchId": batch_id},
            separators=(",", ":"),
        ).encode("utf-8")
        wire_body = raw_body
        headers = {
            "Authorization": f"Bearer {self.config.secret_token}",
            "Content-Type": "application/json",
            "X-Request-ID": trace_id,
            "X-Trace-ID": trace_id,
        }
        if (
            getattr(self.config, "compression_enabled", True)
            and len(raw_body) >= getattr(self.config, "compression_min_bytes", 1024)
        ):
            compressed = gzip.compress(raw_body, compresslevel=6)
            if len(compressed) < len(raw_body):
                wire_body = compressed
                headers["Content-Encoding"] = "gzip"
        self.last_raw_bytes = len(raw_body)
        self.last_wire_bytes = len(wire_body)
        self.total_raw_bytes_sent += len(raw_body)
        self.total_wire_bytes_sent += len(wire_body)
        try:
            resp = self.client.post(url, content=wire_body, headers=headers)
            self.last_status_code = resp.status_code
            if resp.status_code == 200:
                data = resp.json()
                receipts = data.get("receipts")
                if (data.get("deliveryProtocol") != 2 or data.get("batchId") != batch_id
                        or not isinstance(receipts, list) or len(receipts) != len(events)
                        or any(not isinstance(r, dict) or r.get("sourceId") != ev["id"]
                               or r.get("status") not in ("INDEXED", "QUARANTINED")
                               for r, ev in zip(receipts, events))):
                    self.last_error = "Incomplete or invalid delivery acknowledgement; batch retained"
                    self._apply_backoff()
                    return False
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
        delay = min(self.backoff_seconds * jitter, self.max_backoff)
        if self._stop_event is not None:
            self._stop_event.wait(delay)
        else:
            time.sleep(delay)
        self.backoff_seconds = min(self.backoff_seconds * 1.5, self.max_backoff)
