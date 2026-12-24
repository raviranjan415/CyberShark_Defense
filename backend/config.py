import ipaddress
import logging
import os
import secrets
import socket
from pathlib import Path
from typing import Any, ClassVar, Dict, List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict

_VIRTUAL_NIC_MARKERS = (
    "vmware",
    "vmnet",
    "vethernet",
    "virtualbox",
    "vbox",
    "docker",
    "wsl",
    "hyper-v",
    "loopback",
    "isatap",
    "teredo",
    "bluetooth",
)


def is_private_lan_host(host: str) -> bool:
    """Return True if host is an RFC1918 private LAN IPv4 address (excluding loopback)."""
    try:
        ip = ipaddress.ip_address(host.strip())
        return ip.is_private and not ip.is_loopback and not ip.is_link_local and ip.version == 4
    except ValueError:
        return False


def detect_lan_ipv4_candidates() -> List[Dict[str, Any]]:
    """
    Discover non-loopback IPv4 addresses on active network interfaces.
    Ranks primary outbound Wi-Fi/Ethernet NICs ahead of virtual adapters.
    """
    primary_outbound = ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            primary_outbound = s.getsockname()[0]
    except Exception:
        primary_outbound = ""

    seen: Dict[str, Dict[str, Any]] = {}

    try:
        import psutil
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        for iface, iface_addrs in addrs.items():
            st = stats.get(iface)
            if st is not None and not st.isup:
                continue
            low_iface = iface.lower()
            is_virtual = any(marker in low_iface for marker in _VIRTUAL_NIC_MARKERS)
            for addr in iface_addrs:
                if addr.family != socket.AF_INET:
                    continue
                ip = addr.address
                if not ip or ip.startswith("127.") or ip.startswith("169.254.") or ip == "0.0.0.0":
                    continue
                is_primary = (ip == primary_outbound) or (not is_virtual and is_private_lan_host(ip) and not primary_outbound)
                existing = seen.get(ip)
                if not existing or (is_primary and not existing["isPrimary"]):
                    seen[ip] = {
                        "ip": ip,
                        "interface": iface,
                        "isPrimary": ip == primary_outbound,
                        "isVirtual": is_virtual,
                    }
    except Exception:
        pass

    try:
        for _, _, _, _, sockaddr in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = sockaddr[0]
            if not ip or ip.startswith("127.") or ip.startswith("169.254.") or ip == "0.0.0.0":
                continue
            if ip not in seen:
                seen[ip] = {
                    "ip": ip,
                    "interface": "host",
                    "isPrimary": ip == primary_outbound,
                    "isVirtual": False,
                }
    except Exception:
        pass

    if primary_outbound and not primary_outbound.startswith("127.") and primary_outbound not in seen:
        seen[primary_outbound] = {
            "ip": primary_outbound,
            "interface": "outbound",
            "isPrimary": True,
            "isVirtual": False,
        }

    candidates = list(seen.values())
    candidates.sort(key=lambda c: (not c["isPrimary"], c["isVirtual"], c["ip"]))
    return candidates


def detect_primary_lan_ip(candidates: Optional[List[Dict[str, Any]]] = None) -> Optional[str]:
    items = candidates if candidates is not None else detect_lan_ipv4_candidates()
    for item in items:
        if not item.get("isVirtual"):
            return item["ip"]
    return items[0]["ip"] if items else None


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="allow")

    PROJECT_NAME: str = "CyberShark Defense SOC/SIEM Platform"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    
    # Security & JWT
    JWT_SECRET: str = os.getenv("JWT_SECRET", "CyberShark-SOC-SuperSecretKey-2026-ProductionSafe")
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))
    REFRESH_TOKEN_EXPIRE_DAYS: int = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))
    
    # Database
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./cybershark.db")
    
    # CORS
    cors_env: ClassVar[str] = os.getenv("CYBERSHARK_CORS_ORIGINS", "")
    BACKEND_CORS_ORIGINS: List[str] = (
        [origin.strip() for origin in cors_env.split(",") if origin.strip()]
        if cors_env
        else list(dict.fromkeys([
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:3001",
            "http://127.0.0.1:3001",
        ]))
    )
    TRUSTED_HOSTS: List[str] = [
        host.strip()
        for host in os.getenv("CYBERSHARK_TRUSTED_HOSTS", "localhost,127.0.0.1,testserver").split(",")
        if host.strip()
    ]
    
    # Forwarder Settings
    ENROLLMENT_TOKEN: str = os.getenv("ENROLLMENT_TOKEN", "CYBERSHARK-ENROLL-SECRET-2026")
    ALLOW_LEGACY_ENROLLMENT: bool = os.getenv("CYBERSHARK_ALLOW_LEGACY_ENROLLMENT","false").lower()=="true"
    MAX_BATCH_SIZE: int = 500
    MAX_EVENT_PAYLOAD_BYTES: int = 5 * 1024 * 1024  # 5MB
    AGENT_HEARTBEAT_INTERVAL_SECONDS: int = int(os.getenv("CYBERSHARK_HEARTBEAT_INTERVAL", "30"))
    AGENT_CONNECTED_TIMEOUT_SECONDS: int = int(os.getenv("CYBERSHARK_CONNECTED_TIMEOUT", "120"))
    AGENT_TELEMETRY_ACTIVE_THRESHOLD_SECONDS: int = int(os.getenv("CYBERSHARK_TELEMETRY_ACTIVE_THRESHOLD", "300"))
    AGENT_MAX_BACKOFF_SECONDS: int = int(os.getenv("CYBERSHARK_AGENT_MAX_BACKOFF", "60"))
    
    # Ingestion & Inverted Index
    MAX_IN_MEMORY_EVENTS: int = 100000

    # OpenSearch & Redis Infrastructure (Phase 1)
    OPENSEARCH_ENABLED: bool = os.getenv("OPENSEARCH_ENABLED", "false").lower() == "true"
    OPENSEARCH_URL: str = os.getenv("OPENSEARCH_URL", "http://127.0.0.1:9200")
    OPENSEARCH_USER: str = os.getenv("OPENSEARCH_USER", "")
    OPENSEARCH_PASSWORD: str = os.getenv("OPENSEARCH_PASSWORD", "")
    OPENSEARCH_VERIFY_CERTS: bool = os.getenv("OPENSEARCH_VERIFY_CERTS", "true").lower() == "true"
    REDIS_ENABLED: bool = os.getenv("REDIS_ENABLED", "false").lower() == "true"
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
    REDIS_PASSWORD: str = os.getenv("REDIS_PASSWORD", "")

    # Wazuh Engine API (:55000) & Wazuh Indexer (:9200)
    WAZUH_API_URL: str = os.getenv("WAZUH_API_URL", "https://127.0.0.1:55000")
    WAZUH_API_USER: str = os.getenv("WAZUH_API_USER", "wazuh-wui")
    WAZUH_API_PASSWORD: str = os.getenv("WAZUH_API_PASSWORD", "")
    WAZUH_INDEXER_URL: str = os.getenv("WAZUH_INDEXER_URL", "")
    WAZUH_INDEXER_USER: str = os.getenv("WAZUH_INDEXER_USER", "admin")
    WAZUH_INDEXER_PASSWORD: str = os.getenv("WAZUH_INDEXER_PASSWORD", "")
    WAZUH_VERIFY_SSL: bool = os.getenv("WAZUH_VERIFY_SSL", "true").lower() == "true"

    # Network Syslog Receiver & Connector Credential Key
    SYSLOG_ENABLED: bool = os.getenv("CYBERSHARK_SYSLOG_ENABLED", "false").lower() == "true"
    SYSLOG_HOST: str = os.getenv("CYBERSHARK_SYSLOG_HOST", "0.0.0.0")
    SYSLOG_UDP_PORT: int = int(os.getenv("CYBERSHARK_SYSLOG_UDP_PORT", "5514"))
    SYSLOG_TCP_PORT: int = int(os.getenv("CYBERSHARK_SYSLOG_TCP_PORT", "5515"))
    # Comma-separated CIDRs/IPs allowed to send syslog (empty = accept any source; set this in production).
    SYSLOG_ALLOWED_SOURCES: str = os.getenv("CYBERSHARK_SYSLOG_ALLOWED_SOURCES", "")
    SYSLOG_MAX_INFLIGHT: int = int(os.getenv("CYBERSHARK_SYSLOG_MAX_INFLIGHT", "256"))
    SYSLOG_TCP_IDLE_SECONDS: int = int(os.getenv("CYBERSHARK_SYSLOG_TCP_IDLE_SECONDS", "60"))
    SYSLOG_TCP_MAX_CLIENTS: int = int(os.getenv("CYBERSHARK_SYSLOG_TCP_MAX_CLIENTS", "500"))
    SYSLOG_DEFAULT_ORG_ID: str = os.getenv("CYBERSHARK_SYSLOG_ORG_ID", "ORG-CYBERSHARK")
    DEDUP_WINDOW_SECONDS: int = int(os.getenv("CYBERSHARK_DEDUP_WINDOW_SECONDS", "60"))

    # Optional External AI Provider Settings for Grounded Investigation Inventory Reports
    AI_REPORT_PROVIDER: str = os.getenv("AI_REPORT_PROVIDER", "grounded_local")
    AI_API_URL: str = os.getenv("AI_API_URL", "")
    AI_API_KEY: str = os.getenv("AI_API_KEY", "")
    AI_MODEL_NAME: str = os.getenv("AI_MODEL_NAME", "")
    AI_TIMEOUT_SECONDS: int = int(os.getenv("AI_TIMEOUT_SECONDS", "20"))

    # Environment Mode (Strict Isolation: production | development | demo)
    ENVIRONMENT: str = os.getenv("CYBERSHARK_ENV", "production")

    # Configurable Installer & Server URLs (development | local | lan | staging | production)
    DEPLOYMENT_PROFILE: str = os.getenv("CYBERSHARK_DEPLOYMENT_PROFILE", "local")
    BACKEND_HOST: str = os.getenv("CYBERSHARK_BACKEND_HOST", "127.0.0.1")
    BACKEND_PORT: int = int(os.getenv("CYBERSHARK_BACKEND_PORT", "8080"))
    PUBLIC_SERVER_URL: str = os.getenv("CYBERSHARK_PUBLIC_SERVER_URL", "")
    INSTALLER_BASE_URL: str = os.getenv("CYBERSHARK_INSTALLER_BASE_URL", "")
    FORWARDER_VERSION: str = os.getenv("CYBERSHARK_FORWARDER_VERSION", "2.2.0")

    @property
    def resolved_server_url(self) -> str:
        if self.PUBLIC_SERVER_URL.strip():
            return self.PUBLIC_SERVER_URL.strip().rstrip("/")
        host = self.BACKEND_HOST.strip()
        if not host or host in ("0.0.0.0", "::"):
            host = detect_primary_lan_ip() or "127.0.0.1"
        scheme = "https" if self.DEPLOYMENT_PROFILE.lower() in ("staging", "production") else "http"
        return f"{scheme}://{host}:{self.BACKEND_PORT}"

    @property
    def resolved_installer_base_url(self) -> str:
        if self.INSTALLER_BASE_URL.strip():
            return self.INSTALLER_BASE_URL.strip().rstrip("/")
        return self.resolved_server_url

    @property
    def resolved_indexer_url(self) -> str:
        return self.WAZUH_INDEXER_URL.strip() or self.OPENSEARCH_URL

    @property
    def resolved_indexer_user(self) -> str:
        if self.WAZUH_INDEXER_URL.strip():
            return self.WAZUH_INDEXER_USER or self.OPENSEARCH_USER
        return self.OPENSEARCH_USER or self.WAZUH_INDEXER_USER

    @property
    def resolved_indexer_password(self) -> str:
        if self.WAZUH_INDEXER_URL.strip():
            return self.WAZUH_INDEXER_PASSWORD or self.OPENSEARCH_PASSWORD
        return self.OPENSEARCH_PASSWORD or self.WAZUH_INDEXER_PASSWORD

    @property
    def resolved_indexer_verify_ssl(self) -> bool:
        if self.WAZUH_INDEXER_URL.strip():
            return self.WAZUH_VERIFY_SSL
        return self.OPENSEARCH_VERIFY_CERTS

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT.lower() == "production"

    @property
    def is_demo(self) -> bool:
        return self.ENVIRONMENT.lower() == "demo"

    @property
    def is_test(self) -> bool:
        return self.ENVIRONMENT.lower() == "test"


settings = Settings()

# ---------------------------------------------------------------------------------------------
# Secure-by-default secrets. The repository used to ship a fixed JWT signing key and enrollment
# token; anyone who has read the source could forge admin sessions, decrypt stored connector
# credentials (key derived from JWT_SECRET) or enroll rogue forwarders. Published/weak values are
# now replaced by a random per-installation secret that is persisted (0600) so restarts keep
# sessions and encrypted data readable. Provide your own via JWT_SECRET / ENROLLMENT_TOKEN env vars.
# ---------------------------------------------------------------------------------------------
_log = logging.getLogger("cybershark.config")
_KNOWN_DEFAULT_SECRETS = {
    "CyberShark-SOC-SuperSecretKey-2026-ProductionSafe",
    "CYBERSHARK-ENROLL-SECRET-2026",
    "changeme", "secret", "password",
}


def _persisted_secret(name: str, nbytes: int) -> str:
    base = Path(os.getenv("CYBERSHARK_SECRETS_DIR", "./data"))
    path = base / f".{name}"
    try:
        if path.exists():
            val = path.read_text(encoding="utf-8").strip()
            if val:
                return val
        base.mkdir(parents=True, exist_ok=True)
        val = secrets.token_urlsafe(nbytes)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(val)
        _log.warning("Generated a new random %s and stored it in %s (mode 0600).", name, path)
        return val
    except OSError:
        _log.warning("Could not persist %s; using an ephemeral random value for this process.", name)
        return secrets.token_urlsafe(nbytes)


def _is_weak_secret(value: str, min_len: int) -> bool:
    return (not value) or value in _KNOWN_DEFAULT_SECRETS or len(value) < min_len


if _is_weak_secret(settings.JWT_SECRET, 32):
    settings.JWT_SECRET = _persisted_secret("jwt_secret", 48)
if _is_weak_secret(settings.ENROLLMENT_TOKEN, 16):
    settings.ENROLLMENT_TOKEN = _persisted_secret("enrollment_token", 24)

try:
    local_addresses: set[str] = {
        socket.gethostname(),
        socket.getfqdn(),
        "localhost",
        "127.0.0.1",
    }
    for cand in detect_lan_ipv4_candidates():
        local_addresses.add(cand["ip"])
    import urllib.parse as _urlparse
    for _cfg_url in (settings.PUBLIC_SERVER_URL, settings.INSTALLER_BASE_URL):
        if _cfg_url and _cfg_url.strip():
            _parsed = _urlparse.urlparse(_cfg_url.strip())
            if _parsed.hostname:
                local_addresses.add(_parsed.hostname)
            if _parsed.scheme and _parsed.netloc:
                _origin = f"{_parsed.scheme}://{_parsed.netloc}"
                if _origin not in settings.BACKEND_CORS_ORIGINS:
                    settings.BACKEND_CORS_ORIGINS.append(_origin)
    for _, _, _, _, sockaddr in socket.getaddrinfo(socket.gethostname(), None):
        address = sockaddr[0]
        if ":" not in address:
            local_addresses.add(address)
    for address in local_addresses:
        for port in (3000, 3001, 5173):
            for scheme in ("http", "https"):
                origin = f"{scheme}://{address}:{port}"
                if origin not in settings.BACKEND_CORS_ORIGINS:
                    settings.BACKEND_CORS_ORIGINS.append(origin)
        if address not in settings.TRUSTED_HOSTS:
            settings.TRUSTED_HOSTS.append(address)
except Exception:
    pass
