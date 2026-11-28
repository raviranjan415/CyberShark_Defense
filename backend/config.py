import os
import socket
from typing import List, ClassVar
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="allow")

    PROJECT_NAME: str = "CyberShark Defense SOC/SIEM Platform"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    
    # Security & JWT
    JWT_SECRET: str = os.getenv("JWT_SECRET", "CyberShark-SOC-SuperSecretKey-2026-ProductionSafe")
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480  # 8 hours
    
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

    # Environment Mode (Strict Isolation: production | development | demo)
    ENVIRONMENT: str = os.getenv("CYBERSHARK_ENV", "production")

    # Configurable Installer & Server URLs (development | local | lan | staging | production)
    DEPLOYMENT_PROFILE: str = os.getenv("CYBERSHARK_DEPLOYMENT_PROFILE", "local")
    BACKEND_HOST: str = os.getenv("CYBERSHARK_BACKEND_HOST", "127.0.0.1")
    BACKEND_PORT: int = int(os.getenv("CYBERSHARK_BACKEND_PORT", "8080"))
    PUBLIC_SERVER_URL: str = os.getenv("CYBERSHARK_PUBLIC_SERVER_URL", "")
    INSTALLER_BASE_URL: str = os.getenv("CYBERSHARK_INSTALLER_BASE_URL", "")
    FORWARDER_VERSION: str = os.getenv("CYBERSHARK_FORWARDER_VERSION", "2.0.0")

    @property
    def resolved_server_url(self) -> str:
        if self.PUBLIC_SERVER_URL.strip():
            return self.PUBLIC_SERVER_URL.strip().rstrip("/")
        scheme = "https" if self.DEPLOYMENT_PROFILE.lower() in ("lan", "staging", "production") else "http"
        return f"{scheme}://{self.BACKEND_HOST}:{self.BACKEND_PORT}"

    @property
    def resolved_installer_base_url(self) -> str:
        if self.INSTALLER_BASE_URL.strip():
            return self.INSTALLER_BASE_URL.strip().rstrip("/")
        return self.resolved_server_url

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

try:
    local_addresses: set[str] = set()
    local_addresses.add(socket.gethostbyname(socket.gethostname()))
    for _, _, _, _, sockaddr in socket.getaddrinfo(socket.gethostname(), None):
        address = sockaddr[0]
        if ":" not in address:
            local_addresses.add(address)
    for address in local_addresses:
        for port in (3000, 3001):
            origin = f"http://{address}:{port}"
            if origin not in settings.BACKEND_CORS_ORIGINS:
                settings.BACKEND_CORS_ORIGINS.append(origin)
        if address not in settings.TRUSTED_HOSTS:
            settings.TRUSTED_HOSTS.append(address)
except Exception:
    pass
