import os
from typing import List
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
    BACKEND_CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:3000",
        "http://localhost:8080",
    ]
    
    # Forwarder Settings
    ENROLLMENT_TOKEN: str = os.getenv("ENROLLMENT_TOKEN", "CYBERSHARK-ENROLL-SECRET-2026")
    MAX_BATCH_SIZE: int = 500
    MAX_EVENT_PAYLOAD_BYTES: int = 5 * 1024 * 1024  # 5MB
    
    # Ingestion & Inverted Index
    MAX_IN_MEMORY_EVENTS: int = 100000

    # Environment Mode (Strict Isolation: production | development | demo)
    ENVIRONMENT: str = os.getenv("CYBERSHARK_ENV", "production")

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT.lower() == "production"

    @property
    def is_demo(self) -> bool:
        return self.ENVIRONMENT.lower() == "demo"


settings = Settings()
