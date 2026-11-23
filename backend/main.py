import asyncio
import datetime
import json
from contextlib import asynccontextmanager
from typing import List, Set
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from backend.config import settings
from backend.database.session import engine, Base, SessionLocal
from backend.database.seed_data import seed_database
from backend.engine.event_store import event_store

# Import all API routers
from backend.api.routers.auth import router as auth_router
from backend.api.routers.forwarders import router as forwarders_router
from backend.api.routers.events import router as events_router
from backend.api.routers.detections import router as detections_router
from backend.api.routers.incidents import router as incidents_router
from backend.api.routers.assets import router as assets_router
from backend.api.routers.vulnerabilities import router as vulnerabilities_router
from backend.api.routers.threats import router as threats_router
from backend.api.routers.evidence import router as evidence_router
from backend.api.routers.ai import router as ai_router
from backend.api.routers.soar import router as soar_router
from backend.api.routers.connectors import router as connectors_router
from backend.api.routers.audit import router as audit_router
from backend.api.routers.reports import router as reports_router
from backend.api.routers.users import router as users_router
from backend.api.routers.search import router as search_router
from backend.api.routers.posture import router as posture_router
from backend.api.routers.investigations import router as investigations_router
from backend.api.routers.system_health import router as system_health_router
from backend.api.routers.organizations import router as organizations_router
from backend.api.routers.dfir import router as dfir_router
from backend.api.routers.mitre import router as mitre_router


class ConnectionManager:
    """Manages active WebSocket connections for real-time live SOC telemetry streaming."""
    def __init__(self):
        self.active_connections: Set[WebSocket] = set()

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.add(websocket)

    def disconnect(self, websocket: WebSocket):
        self.active_connections.discard(websocket)

    async def broadcast(self, message: dict):
        dead_connections = set()
        for connection in list(self.active_connections):
            try:
                await connection.send_text(json.dumps(message))
            except Exception:
                dead_connections.add(connection)
        for dc in dead_connections:
            self.active_connections.discard(dc)

ws_manager = ConnectionManager()

# Background task for periodic real EPS pulse
async def eps_pulse_task():
    while True:
        try:
            await asyncio.sleep(2.0)
            if ws_manager.active_connections:
                real_eps = event_store.get_real_eps()
                await ws_manager.broadcast({
                    "type": "eps_pulse",
                    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
                    "payload": {"eps": real_eps},
                })
        except asyncio.CancelledError:
            break
        except Exception as e:
            print(f"[WS EPS Task] Error: {e}")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Initialize Database and Tables
    print("[CyberShark Core] Creating database schemas...")
    Base.metadata.create_all(bind=engine)
    
    db = SessionLocal()
    try:
        print("[CyberShark Core] Seeding operational baseline...")
        seed_database(db)
    finally:
        db.close()

    # Event Store -> WebSocket broadcast hook
    loop = asyncio.get_event_loop()
    def on_event_ingested(event: dict):
        if ws_manager.active_connections:
            asyncio.run_coroutine_threadsafe(
                ws_manager.broadcast({
                    "type": "new_event",
                    "timestamp": event.get("timestamp", datetime.datetime.utcnow().isoformat() + "Z"),
                    "payload": {"event": event},
                }),
                loop,
            )

    event_store.add_listener(on_event_ingested)

    # Audit Logger -> Real-time WebSocket broadcaster
    from backend.engine.audit_logger import set_audit_ws_broadcaster
    def on_audit_broadcast(message: dict):
        if ws_manager.active_connections:
            asyncio.run_coroutine_threadsafe(
                ws_manager.broadcast(message),
                loop,
            )
    set_audit_ws_broadcaster(on_audit_broadcast)

    # Start background EPS broadcaster
    pulse_task = asyncio.create_task(eps_pulse_task())

    print("[CyberShark Core] System initialized and ready for telemetry ingestion.")
    yield

    # Shutdown
    pulse_task.cancel()
    event_store.remove_listener(on_event_ingested)
    print("[CyberShark Core] Clean shutdown completed.")

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="CyberShark Defense Real-Time SIEM/SOC, AI Investigation, and Policy-Governed SOAR Platform.",
    lifespan=lifespan,
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:[0-9]+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# OWASP Security Headers Middleware
from fastapi import Request

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    if request.method == "OPTIONS":
        return await call_next(request)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response

# Register All API Routers under /api/v1
app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(forwarders_router, prefix=settings.API_V1_STR)
app.include_router(events_router, prefix=settings.API_V1_STR)
app.include_router(detections_router, prefix=settings.API_V1_STR)
app.include_router(incidents_router, prefix=settings.API_V1_STR)
app.include_router(assets_router, prefix=settings.API_V1_STR)
app.include_router(vulnerabilities_router, prefix=settings.API_V1_STR)
app.include_router(threats_router, prefix=settings.API_V1_STR)
app.include_router(evidence_router, prefix=settings.API_V1_STR)
app.include_router(ai_router, prefix=settings.API_V1_STR)
app.include_router(soar_router, prefix=settings.API_V1_STR)
app.include_router(connectors_router, prefix=settings.API_V1_STR)
app.include_router(audit_router, prefix=settings.API_V1_STR)
app.include_router(reports_router, prefix=settings.API_V1_STR)
app.include_router(users_router, prefix=settings.API_V1_STR)
app.include_router(search_router, prefix=settings.API_V1_STR)
app.include_router(posture_router, prefix=settings.API_V1_STR)
app.include_router(investigations_router, prefix=settings.API_V1_STR)
app.include_router(system_health_router, prefix=settings.API_V1_STR)
app.include_router(organizations_router, prefix=settings.API_V1_STR)
app.include_router(dfir_router, prefix=settings.API_V1_STR)
app.include_router(mitre_router, prefix=settings.API_V1_STR)


# Real-time Telemetry WebSocket Endpoint
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep connection alive; accept any ping/heartbeat from client
            data = await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)

# System Health & Readiness Endpoints
@app.get("/health")
@app.get(f"{settings.API_V1_STR}/health")
def health_check():
    return {
        "status": "healthy",
        "service": "CyberShark Defense Gateway",
        "version": settings.VERSION,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
    }

@app.get("/ready")
@app.get(f"{settings.API_V1_STR}/ready")
def readiness_check():
    return {
        "status": "ready",
        "database": "connected",
        "eventStore": f"{event_store.count()} events indexed",
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
    }
