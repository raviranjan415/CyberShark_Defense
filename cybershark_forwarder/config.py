import os
import socket
from typing import Optional
from pydantic import BaseModel

class ForwarderConfig(BaseModel):
    server_url: str = os.getenv("CYBERSHARK_SERVER", "http://localhost:8080")
    enrollment_token: str = os.getenv("ENROLLMENT_TOKEN", "CYBERSHARK-ENROLL-SECRET-2026")
    forwarder_id: str = os.getenv("FORWARDER_ID", "")
    secret_token: str = os.getenv("FORWARDER_SECRET", "")
    hostname: str = socket.gethostname()
    os_type: str = "Windows" if os.name == "nt" else "Linux"
    version: str = "1.0.0"
    mode: str = os.getenv("CYBERSHARK_ENV", "production")
    log_file_path: Optional[str] = os.getenv("FORWARDER_LOG_FILE", None)
    buffer_dir: str = os.getenv("BUFFER_DIR", "./forwarder_buffer")
    max_buffer_events: int = 10000
    batch_size: int = 100
    flush_interval_seconds: float = 1.5
    heartbeat_interval_seconds: float = 5.0
    state_file: str = os.getenv("STATE_FILE", "./forwarder_buffer/forwarder_state.json")
