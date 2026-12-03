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
from backend.api.routers.orchestrator import router as orchestrator_router
from backend.api.routers.ingest import router as ingest_router
from backend.api.routers.logs import router as logs_router
from backend.api.routers.agents import router as agents_router
from backend.api.routers.analyst_playbooks import router as analyst_playbooks_router
from backend.api.routers.notifications import router as notifications_router
from backend.api.routers.watchlists import router as watchlists_router
from backend.api.routers.collaboration import router as collaboration_router


class ConnectionManager:
    """Manages active authenticated WebSocket connections for tenant-isolated real-time SOC telemetry streaming."""
    def __init__(self):
        self.active_connections: dict[WebSocket, str] = {}
        self.connection_filters: dict[WebSocket, str] = {}
        self.device_connections: dict[str, set[WebSocket]] = {}

    async def connect(self, websocket: WebSocket, org_id: str = "ORG-CYBERSHARK", device_id: str | None = None):
        await websocket.accept()
        self.active_connections[websocket] = org_id
        if device_id:
            self.device_connections.setdefault(device_id, set()).add(websocket)

    def set_filter(self, websocket: WebSocket, filter_str: str):
        clean = (filter_str or "").strip().lower()
        if clean:
            self.connection_filters[websocket] = clean
        else:
            self.connection_filters.pop(websocket, None)

    def disconnect(self, websocket: WebSocket):
        self.active_connections.pop(websocket, None)
        self.connection_filters.pop(websocket, None)
        for dev_id, sockets in list(self.device_connections.items()):
            sockets.discard(websocket)
            if not sockets:
                self.device_connections.pop(dev_id, None)

    async def disconnect_device(self, device_id: str, reason: str = "Device enrollment revoked"):
        sockets = list(self.device_connections.pop(device_id, set()))
        for ws in sockets:
            self.active_connections.pop(ws, None)
            self.connection_filters.pop(ws, None)
            try:
                await ws.close(code=4003, reason=reason)
            except Exception:
                pass

    async def broadcast(self, message: dict, target_org_id: str | None = None):
        dead_connections = []
        serialized = json.dumps(message)
        ser_lower = serialized.lower()
        is_event = message.get("type") == "new_event"
        for connection, conn_org in list(self.active_connections.items()):
            if target_org_id and conn_org != target_org_id:
                continue
            if is_event and connection in self.connection_filters:
                if self.connection_filters[connection] not in ser_lower:
                    continue
            try:
                await connection.send_text(serialized)
            except Exception:
                dead_connections.append(connection)
        for dc in dead_connections:
            self.active_connections.pop(dc, None)
            self.connection_filters.pop(dc, None)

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
    print("[CyberShark Core] Running database schema migrations and verification...")
    from backend.database.migrations.runner import run_pending_migrations
    mig_res = run_pending_migrations(engine)
    print(f"[CyberShark Core] Schema verified at version {mig_res['version']} (added={mig_res['applied_columns']})")
    
    db = SessionLocal()
    try:
        print("[CyberShark Core] Seeding operational baseline...")
        seed_database(db)
    finally:
        db.close()

    # Validate local/staging/production installer & server URL configuration at startup
    try:
        from backend.api.routers.forwarders import verify_installer_configuration
        cfg_check = verify_installer_configuration()
        if cfg_check["installerStatus"] != "INSTALLER_AVAILABLE":
            print(f"[CyberShark Core] WARNING Installer Config ({cfg_check['installerStatus']}): {cfg_check['diagnostics']}")
        else:
            print(f"[CyberShark Core] Installer endpoint verified: {cfg_check['windowsInstallerUrl']}")
    except Exception as exc:
        print(f"[CyberShark Core] Installer config validation error: {exc}")

    # Event Store -> WebSocket broadcast hook
    loop = asyncio.get_event_loop()
    def on_event_ingested(event: dict):
        if ws_manager.active_connections:
            ev_org = event.get("orgId") or event.get("org_id") or "ORG-CYBERSHARK"
            asyncio.run_coroutine_threadsafe(
                ws_manager.broadcast({
                    "type": "new_event",
                    "timestamp": event.get("timestamp", datetime.datetime.now(datetime.timezone.utc).isoformat()),
                    "payload": {"event": event},
                }, target_org_id=ev_org),
                loop,
            )

    event_store.add_listener(on_event_ingested)

    # Audit Logger -> Tenant-Isolated Real-time WebSocket broadcaster
    from backend.engine.audit_logger import set_audit_ws_broadcaster
    def on_audit_broadcast(message: dict):
        if ws_manager.active_connections:
            target_org = message.get("payload", {}).get("orgId")
            asyncio.run_coroutine_threadsafe(
                ws_manager.broadcast(message, target_org_id=target_org),
                loop,
            )
    set_audit_ws_broadcaster(on_audit_broadcast)

    # Start background EPS broadcaster
    pulse_task = asyncio.create_task(eps_pulse_task())

    # Start async Network Syslog receiver if enabled
    from backend.engine.syslog_receiver import syslog_receiver
    if settings.SYSLOG_ENABLED:
        await syslog_receiver.start()

    print("[CyberShark Core] System initialized and ready for telemetry ingestion.")
    yield

    # Shutdown
    pulse_task.cancel()
    if syslog_receiver.running:
        await syslog_receiver.stop()
    event_store.remove_listener(on_event_ingested)
    print("[CyberShark Core] Clean shutdown completed.")

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="CyberShark Defense Real-Time SIEM/SOC, AI Investigation, and Policy-Governed SOAR Platform.",
    lifespan=lifespan,
)

from starlette.middleware.trustedhost import TrustedHostMiddleware

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=settings.TRUSTED_HOSTS,
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.BACKEND_CORS_ORIGINS,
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
app.include_router(orchestrator_router, prefix=settings.API_V1_STR)
app.include_router(ingest_router, prefix=settings.API_V1_STR)
app.include_router(logs_router, prefix=settings.API_V1_STR)
app.include_router(agents_router, prefix=settings.API_V1_STR)
app.include_router(analyst_playbooks_router, prefix=settings.API_V1_STR)
app.include_router(notifications_router, prefix=settings.API_V1_STR)
app.include_router(watchlists_router, prefix=settings.API_V1_STR)
app.include_router(collaboration_router, prefix=settings.API_V1_STR)


# Real-time Telemetry WebSocket Endpoint (Authenticated & Tenant-Scoped)
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    from fastapi.security import HTTPAuthorizationCredentials
    from backend.api.deps import get_current_user

    token = websocket.query_params.get("token")
    if not token:
        auth_header = websocket.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header.replace("Bearer ", "").strip()

    if not token:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication token required")
        return

    db = SessionLocal()
    try:
        user = get_current_user(HTTPAuthorizationCredentials(scheme="Bearer", credentials=token), db)
        org_id = getattr(user, "org_id", "ORG-CYBERSHARK") or "ORG-CYBERSHARK"
    except Exception:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Invalid or revoked token")
        return
    finally:
        db.close()

    await ws_manager.connect(websocket, org_id=org_id)
    try:
        while True:
            # Keep connection alive; answer client ping/pong heartbeats cleanly
            raw_msg = await websocket.receive_text()
            if raw_msg.strip().lower() == "ping":
                await websocket.send_text(json.dumps({
                    "type": "pong",
                    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
                }))
            else:
                try:
                    parsed = json.loads(raw_msg)
                    if isinstance(parsed, dict) and parsed.get("type") == "ping":
                        await websocket.send_text(json.dumps({
                            "type": "pong",
                            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
                        }))
                    elif isinstance(parsed, dict) and parsed.get("type") == "subscribe_filter":
                        ws_manager.set_filter(websocket, str(parsed.get("filter") or ""))
                        await websocket.send_text(json.dumps({
                            "type": "filter_updated",
                            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
                            "payload": {"filter": str(parsed.get("filter") or "")},
                        }))
                except Exception:
                    pass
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
    from backend.infrastructure.postgres import postgres_health_check
    from backend.infrastructure.opensearch import opensearch_service
    from backend.infrastructure.redis import redis_service
    from backend.database.migrations.runner import verify_schema_compatibility

    pg_health = postgres_health_check()
    schema_health = verify_schema_compatibility(engine)
    os_health = opensearch_service.health_check()
    rd_health = redis_service.health_check()
    degraded = (
        (not pg_health["connected"])
        or (not schema_health["compatible"])
        or (os_health["enabled"] and not os_health["connected"])
        or (rd_health["enabled"] and not rd_health["connected"])
    )
    return {
        "status": "degraded" if degraded else "ready",
        "database": "connected" if pg_health["connected"] else "error",
        "schema": schema_health,
        "postgres": pg_health,
        "opensearch": os_health,
        "redis": rd_health,
        "eventStore": f"{event_store.count()} events indexed",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
    }
