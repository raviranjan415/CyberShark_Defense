import os
import json
import socket
from typing import List, Optional
from pydantic import BaseModel, Field

WINDOWS_ALL_SECURITY_CHANNELS: List[str] = [
    "Security",
    "System",
    "Application",
    "Setup",
    "Windows PowerShell",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Sysmon/Operational",
    "Windows Defender",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational",
]


def resolve_windows_channels_for_profile(profile: str, configured_channels: Optional[List[str]] = None) -> List[str]:
    p = (profile or "basic").strip().lower()
    if p == "auth":
        return [
            "Security",
            "System",
            "Windows PowerShell",
            "Microsoft-Windows-PowerShell/Operational",
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
            "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational",
            "Microsoft-Windows-Sysmon/Operational",
        ]
    if p == "custom" and configured_channels:
        return list(configured_channels)
    return list(WINDOWS_ALL_SECURITY_CHANNELS)


def detect_local_ip() -> str:
    """Resolve the host's primary non-loopback LAN IPv4 address without hardcoding."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
                return ip
    except Exception:
        pass
    try:
        for _, _, _, _, sockaddr in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = sockaddr[0]
            if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
                return ip
    except Exception:
        pass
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
    version: str = "2.2.0"
    mode: str = Field(default_factory=lambda: os.getenv("CYBERSHARK_ENV", "production"))
    collection_profile: str = Field(default_factory=lambda: os.getenv("COLLECTION_PROFILE", "basic"))
    windows_channels: List[str] = Field(
        default_factory=lambda: json.loads(os.getenv("CYBERSHARK_WINDOWS_CHANNELS", json.dumps(WINDOWS_ALL_SECURITY_CHANNELS)))
    )
    linux_log_paths: List[str] = Field(
        default_factory=lambda: json.loads(os.getenv("CYBERSHARK_LINUX_LOG_PATHS", '["/var/log/auth.log","/var/log/secure","/var/log/syslog","/var/log/audit/audit.log","/var/log/kern.log","/var/log/messages"]'))
    )
    log_file_path: Optional[str] = Field(default_factory=lambda: os.getenv("FORWARDER_LOG_FILE", None))
    extra_log_paths: List[str] = Field(default_factory=lambda: json.loads(os.getenv("CYBERSHARK_EXTRA_LOG_PATHS", "[]")))
    collect_journal: bool = Field(default_factory=lambda: os.getenv("CYBERSHARK_COLLECT_JOURNAL", "true").lower() == "true")
    buffer_dir: str = Field(default_factory=lambda: os.getenv("BUFFER_DIR", "./forwarder_buffer"))
    max_buffer_events: int = Field(default_factory=lambda: int(os.getenv("CYBERSHARK_BUFFER_MAX_EVENTS", "100000")), ge=1)
    batch_size: int = Field(100, ge=1, le=500)
    max_batch_bytes: int = Field(default_factory=lambda: int(os.getenv("CYBERSHARK_MAX_BATCH_BYTES", str(1024 * 1024))), ge=4096)
    compression_enabled: bool = Field(default_factory=lambda: os.getenv("CYBERSHARK_COMPRESSION_ENABLED", "true").lower() == "true")
    compression_min_bytes: int = Field(default_factory=lambda: int(os.getenv("CYBERSHARK_COMPRESSION_MIN_BYTES", "1024")), ge=128)
    flush_interval_seconds: float = 1.5
    heartbeat_interval_seconds: float = Field(default_factory=lambda: float(os.getenv("CYBERSHARK_HEARTBEAT_INTERVAL", "20.0")))
    adaptive_heartbeat_idle_seconds: float = Field(default_factory=lambda: float(os.getenv("CYBERSHARK_IDLE_HEARTBEAT_INTERVAL", "30.0")))
    max_backoff_seconds: float = Field(default_factory=lambda: float(os.getenv("CYBERSHARK_AGENT_MAX_BACKOFF", "60.0")))
    state_file: str = Field(default_factory=lambda: os.getenv("STATE_FILE", "./forwarder_buffer/forwarder_state.json"))
    tls_verify: bool = True
    tls_ca_bundle: Optional[str] = Field(default_factory=lambda: os.getenv("CYBERSHARK_CA_BUNDLE", None))
