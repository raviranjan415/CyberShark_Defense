import os
import socket
from typing import List, Optional
from pydantic import BaseModel, Field


def detect_local_ip() -> str:
    """Resolve the host's primary outbound IPv4 address without hardcoding."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"


class ForwarderConfig(BaseModel):
    server_url: str = Field(default_factory=lambda: os.getenv("CYBERSHARK_SERVER", "http://localhost:8080"))
    enrollment_token: str = Field(default_factory=lambda: os.getenv("ENROLLMENT_TOKEN", ""))
    forwarder_id: str = Field(default_factory=lambda: os.getenv("FORWARDER_ID", ""))
    secret_token: str = Field(default_factory=lambda: os.getenv("FORWARDER_SECRET", ""))
    hostname: str = Field(default_factory=socket.gethostname)
    ip_address: str = Field(default_factory=detect_local_ip)
    os_type: str = "Windows" if os.name == "nt" else "Linux"
    version: str = "2.0.0"
    mode: str = Field(default_factory=lambda: os.getenv("CYBERSHARK_ENV", "production"))
    collection_profile: str = Field(default_factory=lambda: os.getenv("COLLECTION_PROFILE", "basic"))
    windows_channels: List[str] = Field(
        default_factory=lambda: ["System", "Application", "Security", "Microsoft-Windows-PowerShell/Operational"]
    )
    linux_log_paths: List[str] = Field(
        default_factory=lambda: ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/audit/audit.log", "/var/log/kern.log"]
    )
    log_file_path: Optional[str] = Field(default_factory=lambda: os.getenv("FORWARDER_LOG_FILE", None))
    buffer_dir: str = Field(default_factory=lambda: os.getenv("BUFFER_DIR", "./forwarder_buffer"))
    max_buffer_events: int = 10000
    batch_size: int = 100
    flush_interval_seconds: float = 1.5
    heartbeat_interval_seconds: float = Field(default_factory=lambda: float(os.getenv("CYBERSHARK_HEARTBEAT_INTERVAL", "30.0")))
    max_backoff_seconds: float = Field(default_factory=lambda: float(os.getenv("CYBERSHARK_AGENT_MAX_BACKOFF", "60.0")))
    state_file: str = Field(default_factory=lambda: os.getenv("STATE_FILE", "./forwarder_buffer/forwarder_state.json"))
    tls_verify: bool = True
    tls_ca_bundle: Optional[str] = Field(default_factory=lambda: os.getenv("CYBERSHARK_CA_BUNDLE", None))
