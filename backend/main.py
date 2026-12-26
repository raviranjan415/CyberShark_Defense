import asyncio
import datetime
import json
import os
import threading
import time
import uuid
import zlib
from contextlib import asynccontextmanager
from typing import List, Set
from fastapi import Depends, FastAPI, Request, Response, WebSocket, WebSocketDisconnect, status
from backend.api.deps import require_permission, require_any_permission, require_write_access
from fastapi.middleware.cors import CORSMiddleware
from backend.config import settings
from backend.database.session import engine, Base, SessionLocal
from backend.database.seed_data import seed_database
from backend.engine.event_store import event_store

# Import all API routers
from backend.api.routers.auth import router as auth_router
from backend.api.routers.forwarders import router as forwarders_router
from backend.api.routers.collection_health import router as collection_health_router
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
        self.tokens = {}
        self.active_connections: dict[WebSocket, str] = {}
        self.connection_filters: dict[WebSocket, str] = {}
        self.device_connections: dict[str, set[WebSocket]] = {}
        self._loop = None

    def bind_loop(self, loop):
        self._loop = loop

    def dispatch_threadsafe(self, message: dict, target_org_id: str | None = None):
        if not self.active_connections:
            return
        if self._loop and self._loop.is_running():
            asyncio.run_coroutine_threadsafe(self.broadcast(message, target_org_id=target_org_id), self._loop)

    async def connect(self, websocket: WebSocket, org_id: str = "ORG-CYBERSHARK", device_id: str | None = None):
        if "cybershark" in getattr(websocket, "scope", {}).get("subprotocols", []):
            await websocket.accept(subprotocol="cybershark")
        else:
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
        self.tokens.pop(websocket, None)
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

    @staticmethod
    def authorize_stream(token, tenant, message):
        from fastapi.security import HTTPAuthorizationCredentials
        from backend.api.deps import get_current_user, effective_permissions
        from backend.api.routers.collaboration import _ensure_channel_access
        with SessionLocal() as db:
            try:
                user = get_current_user(HTTPAuthorizationCredentials(scheme="Bearer", credentials=token), db)
                if user.org_id != tenant:
                    return "close"
                perms = effective_permissions(user)
            except Exception:
                return "close"
            kind = message.get("type")
            if kind == "permissions_updated":
                target_uid = (message.get("payload") or {}).get("userId")
                if target_uid and user.id != target_uid:
                    return "skip"
                return "allow" if "VIEW_EVENTS" in perms else "allow_clear_filters"
            if kind == "collaboration_message":
                try:
                    _ensure_channel_access(db, message["payload"]["channelId"], user, tenant)
                    return "allow"
                except Exception:
                    return "skip"
            required = {"audit_event": "VIEW_AUDIT", "new_event": "VIEW_EVENTS", "eps_pulse": "VIEW_EVENTS"}
            return "allow" if required.get(kind) in perms else "skip"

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
                if connection in self.tokens:
                    decision = await asyncio.to_thread(self.authorize_stream, self.tokens[connection], conn_org, message)
                    if decision == "close":
                        dead_connections.append(connection)
                        await connection.close(code=4003, reason="Session no longer valid")
                        continue
                    if decision == "allow_clear_filters":
                        self.connection_filters.pop(connection, None)
                    elif decision != "allow":
                        continue
                await connection.send_text(serialized)
            except Exception:
                dead_connections.append(connection)
        for dc in dead_connections:
            self.disconnect(dc)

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
                    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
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
    ws_manager.bind_loop(loop)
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
    from backend.engine.auto_triage import auto_review_loop
    advisory_task = asyncio.create_task(auto_review_loop())
    from backend.engine.detection_delivery import maintenance
    monitor_task = asyncio.create_task(maintenance())
    from backend.engine.scheduler import scheduler
    scheduler.start()

    # Start async Network Syslog receiver if enabled
    from backend.engine.syslog_receiver import syslog_receiver
    if settings.SYSLOG_ENABLED:
        await syslog_receiver.start()

    # Raise AnyIO sync worker thread ceiling (default 40 -> 128) so 250 concurrent sync requests don't pool-starve
    try:
        import anyio
        anyio.to_thread.current_default_thread_limiter().total_tokens = int(os.getenv("CYBERSHARK_ANYIO_THREADS", "128"))
    except Exception:
        pass

    print("[CyberShark Core] System initialized and ready for telemetry ingestion.")
    yield

    # Shutdown
    await scheduler.stop()
    pulse_task.cancel()
    advisory_task.cancel()
    monitor_task.cancel()
    await asyncio.gather(monitor_task,advisory_task,pulse_task,return_exceptions=True)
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

_METRICS_LOCK = threading.Lock()
_HTTP_METRICS = {
    "requests_total": 0,
    "errors_5xx_total": 0,
    "latency_ms_sum": 0.0,
}


class GzipRequestMiddleware:
    """Safely decompress inbound Content-Encoding: gzip JSON requests with strict decompressed size bounds."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        headers = [(k.lower(), v) for k, v in (scope.get("headers") or [])]
        enc = ""
        for k, v in headers:
            if k == b"content-encoding":
                enc = v.decode("latin-1").strip().lower()
                break
        if "gzip" not in enc:
            return await self.app(scope, receive, send)

        max_uncompressed = settings.MAX_EVENT_PAYLOAD_BYTES + 65536
        decompressor = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
        raw_parts: List[bytes] = []
        total_out = 0
        total_in = 0
        more_body = True
        try:
            while more_body:
                msg = await receive()
                if msg.get("type") != "http.request":
                    continue
                chunk = msg.get("body", b"")
                total_in += len(chunk)
                if total_in > max_uncompressed:
                    resp = {"detail": "Compressed request exceeds payload limit"}
                    body_bytes = json.dumps(resp).encode()
                    await send({"type": "http.response.start", "status": 413, "headers": [(b"content-type", b"application/json")]})
                    await send({"type": "http.response.body", "body": body_bytes})
                    return
                if chunk:
                    out = decompressor.decompress(chunk, max_uncompressed - total_out + 1)
                    total_out += len(out)
                    if total_out > max_uncompressed or decompressor.unconsumed_tail:
                        resp = {"detail": "Decompressed request exceeds payload limit"}
                        body_bytes = json.dumps(resp).encode()
                        await send({"type": "http.response.start", "status": 413, "headers": [(b"content-type", b"application/json")]})
                        await send({"type": "http.response.body", "body": body_bytes})
                        return
                    raw_parts.append(out)
                more_body = bool(msg.get("more_body", False))
            tail = decompressor.flush()
            if tail:
                total_out += len(tail)
                if total_out > max_uncompressed:
                    resp = {"detail": "Decompressed request exceeds payload limit"}
                    body_bytes = json.dumps(resp).encode()
                    await send({"type": "http.response.start", "status": 413, "headers": [(b"content-type", b"application/json")]})
                    await send({"type": "http.response.body", "body": body_bytes})
                    return
                raw_parts.append(tail)
        except zlib.error:
            body_bytes = json.dumps({"detail": "Invalid gzip payload"}).encode()
            await send({"type": "http.response.start", "status": 400, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": body_bytes})
            return

        decompressed_body = b"".join(raw_parts)
        new_headers = [
            (k, v) for k, v in (scope.get("headers") or [])
            if k.lower() not in (b"content-encoding", b"content-length")
        ]
        new_headers.append((b"content-length", str(len(decompressed_body)).encode("latin-1")))
        new_scope = dict(scope)
        new_scope["headers"] = new_headers
        sent = False

        async def replay_receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": decompressed_body, "more_body": False}
            return {"type": "http.disconnect"}

        return await self.app(new_scope, replay_receive, send)


class RequestTraceMiddleware:
    """Propagates X-Request-ID / X-Trace-ID and captures aggregate latency telemetry without secrets."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        req_id = ""
        for k, v in (scope.get("headers") or []):
            if k.lower() in (b"x-request-id", b"x-trace-id"):
                req_id = v.decode("latin-1").strip()[:64]
                if req_id:
                    break
        if not req_id:
            req_id = f"TRC-{uuid.uuid4().hex[:12]}"
        from backend.engine.audit_logger import set_current_trace_id, reset_current_trace_id
        from backend.api.deps import begin_request_perm_cache, end_request_perm_cache
        t0 = time.perf_counter()
        status_code_holder = [200]
        trace_tok = set_current_trace_id(req_id)
        perm_tok = begin_request_perm_cache()

        async def send_wrapper(message):
            if message.get("type") == "http.response.start":
                status_code_holder[0] = int(message.get("status", 200))
                hdrs = list(message.get("headers") or [])
                hdrs.append((b"x-request-id", req_id.encode("latin-1")))
                hdrs.append((b"x-trace-id", req_id.encode("latin-1")))
                message = {**message, "headers": hdrs}
            return await send(message)

        try:
            return await self.app(scope, receive, send_wrapper)
        finally:
            end_request_perm_cache(perm_tok)
            reset_current_trace_id(trace_tok)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            with _METRICS_LOCK:
                _HTTP_METRICS["requests_total"] += 1
                _HTTP_METRICS["latency_ms_sum"] += dt_ms
                if status_code_holder[0] >= 500:
                    _HTTP_METRICS["errors_5xx_total"] += 1


class RateLimitMiddleware:
    """Pure ASGI rate-limiting middleware avoiding BaseHTTPMiddleware stream task allocation."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        from backend.api.rate_limit import EXEMPT_PREFIXES, configured_limit, limiter
        limit = configured_limit()
        path = scope.get("path", "")
        if limit > 0 and path.startswith("/api") and not path.startswith(EXEMPT_PREFIXES):
            client_info = scope.get("client")
            host_ip = client_info[0] if client_info else "unknown"
            wait = limiter.check(host_ip, limit)
            if wait:
                body_bytes = json.dumps({"detail": "Too many requests. Slow down."}).encode()
                await send({
                    "type": "http.response.start",
                    "status": 429,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"retry-after", str(wait).encode("latin-1")),
                        (b"content-length", str(len(body_bytes)).encode("latin-1")),
                    ],
                })
                await send({"type": "http.response.body", "body": body_bytes})
                return
        return await self.app(scope, receive, send)


class SecurityHeadersMiddleware:
    """Pure ASGI OWASP security-header injector avoiding BaseHTTPMiddleware overhead."""

    _SEC_HEADERS = (
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"x-xss-protection", b"1; mode=block"),
        (b"strict-transport-security", b"max-age=31536000; includeSubDomains"),
        (b"referrer-policy", b"strict-origin-when-cross-origin"),
        (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
    )

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("method") == "OPTIONS":
            return await self.app(scope, receive, send)

        async def send_wrapper(message):
            if message.get("type") == "http.response.start":
                hdrs = list(message.get("headers") or [])
                hdrs.extend(self._SEC_HEADERS)
                message = {**message, "headers": hdrs}
            return await send(message)

        return await self.app(scope, receive, send_wrapper)


app.add_middleware(GzipRequestMiddleware)
app.add_middleware(RequestTraceMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=settings.TRUSTED_HOSTS,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.BACKEND_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(SecurityHeadersMiddleware)

# Register All API Routers under /api/v1
app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(forwarders_router, prefix=settings.API_V1_STR)
app.include_router(collection_health_router, prefix=settings.API_V1_STR)
app.include_router(events_router, prefix=settings.API_V1_STR)
app.include_router(detections_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_permission("VIEW_ALERTS")), Depends(require_write_access)])
app.include_router(incidents_router, prefix=settings.API_V1_STR)
app.include_router(assets_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_any_permission("VIEW_ALERTS", "VIEW_AUDIT", "VIEW_PROVENANCE")), Depends(require_write_access)])
app.include_router(vulnerabilities_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_any_permission("VIEW_ALERTS", "VIEW_AUDIT", "VIEW_PROVENANCE")), Depends(require_write_access)])
app.include_router(threats_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_any_permission("VIEW_ALERTS", "VIEW_AUDIT", "VIEW_PROVENANCE")), Depends(require_write_access)])
app.include_router(evidence_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_any_permission("VIEW_ALERTS", "VIEW_AUDIT", "VIEW_PROVENANCE")), Depends(require_write_access)])
from backend.api.routers.triage import router as triage_router
app.include_router(triage_router, prefix=settings.API_V1_STR)
app.include_router(ai_router, prefix=settings.API_V1_STR)
app.include_router(soar_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_permission("VIEW_ALERTS")), Depends(require_write_access)])
app.include_router(connectors_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_any_permission("VIEW_ALERTS", "VIEW_AUDIT", "VIEW_PROVENANCE")), Depends(require_write_access)])
app.include_router(audit_router, prefix=settings.API_V1_STR)
app.include_router(reports_router, prefix=settings.API_V1_STR)
app.include_router(users_router, prefix=settings.API_V1_STR)
app.include_router(search_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_permission("SEARCH")), Depends(require_permission("VIEW_EVENTS"))])
app.include_router(posture_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_permission("VIEW_ALERTS")), Depends(require_write_access)])
app.include_router(investigations_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_any_permission("VIEW_ALERTS", "VIEW_AUDIT", "VIEW_PROVENANCE")), Depends(require_write_access)])
app.include_router(system_health_router, prefix=settings.API_V1_STR)
app.include_router(organizations_router, prefix=settings.API_V1_STR)
app.include_router(dfir_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_permission("INVESTIGATE_INCIDENTS")), Depends(require_write_access)])
app.include_router(mitre_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_any_permission("VIEW_ALERTS", "VIEW_AUDIT", "VIEW_PROVENANCE")), Depends(require_write_access)])
app.include_router(orchestrator_router, prefix=settings.API_V1_STR)
app.include_router(ingest_router, prefix=settings.API_V1_STR)
app.include_router(logs_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_permission("VIEW_LOGS")), Depends(require_permission("VIEW_EVENTS"))])
app.include_router(agents_router, prefix=settings.API_V1_STR)
app.include_router(analyst_playbooks_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_any_permission("VIEW_ALERTS", "VIEW_AUDIT", "VIEW_PROVENANCE")), Depends(require_write_access)])
app.include_router(notifications_router, prefix=settings.API_V1_STR)
app.include_router(watchlists_router, prefix=settings.API_V1_STR)
app.include_router(collaboration_router, prefix=settings.API_V1_STR)


# Real-time Telemetry WebSocket Endpoint (Authenticated & Tenant-Scoped)
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    from fastapi.security import HTTPAuthorizationCredentials
    from backend.api.deps import get_current_user

    protocols = websocket.scope.get("subprotocols", [])
    token = next((p[7:] for p in protocols if p.startswith("bearer.")), None)
    token = token or websocket.query_params.get("token")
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

    ws_manager.tokens[websocket] = token
    await ws_manager.connect(websocket, org_id=org_id)
    try:
        while True:
            # Keep connection alive; answer client ping/pong heartbeats cleanly
            raw_msg = await websocket.receive_text()
            if raw_msg.strip().lower() == "ping":
                await websocket.send_text(json.dumps({
                    "type": "pong",
                    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
                }))
            else:
                try:
                    parsed = json.loads(raw_msg)
                    if isinstance(parsed, dict) and parsed.get("type") == "ping":
                        await websocket.send_text(json.dumps({
                            "type": "pong",
                            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
                        }))
                    elif isinstance(parsed, dict) and parsed.get("type") == "subscribe_filter":
                        ws_manager.set_filter(websocket, str(parsed.get("filter") or ""))
                        await websocket.send_text(json.dumps({
                            "type": "filter_updated",
                            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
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
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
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
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
    }


@app.get("/metrics")
@app.get(f"{settings.API_V1_STR}/system-health/metrics")
def prometheus_metrics():
    """Prometheus-compatible operational gauges without credentials or tenant PII."""
    import psutil
    from backend.database.models import PendingDetectionModel

    proc = psutil.Process(os.getpid())
    rss_bytes = proc.memory_info().rss
    pending_det = 0
    try:
        with SessionLocal() as db:
            pending_det = db.query(PendingDetectionModel).count()
    except Exception:
        pending_det = 0

    with _METRICS_LOCK:
        req_total = _HTTP_METRICS["requests_total"]
        err_5xx = _HTTP_METRICS["errors_5xx_total"]
        lat_sum = round(_HTTP_METRICS["latency_ms_sum"], 3)

    lines = [
        "# HELP cybershark_events_indexed_total Current events in active EventStore",
        "# TYPE cybershark_events_indexed_total gauge",
        f"cybershark_events_indexed_total {event_store.count()}",
        "# HELP cybershark_ingestion_eps Current live events per second",
        "# TYPE cybershark_ingestion_eps gauge",
        f"cybershark_ingestion_eps {event_store.get_real_eps()}",
        "# HELP cybershark_pending_detections Number of queued detection evaluation jobs",
        "# TYPE cybershark_pending_detections gauge",
        f"cybershark_pending_detections {pending_det}",
        "# HELP cybershark_dlq_events Total quarantined events in dead-letter storage",
        "# TYPE cybershark_dlq_events gauge",
        f"cybershark_dlq_events {len(event_store.get_quarantined_events(limit=5000))}",
        "# HELP cybershark_process_rss_bytes Resident set size of backend process in bytes",
        "# TYPE cybershark_process_rss_bytes gauge",
        f"cybershark_process_rss_bytes {rss_bytes}",
        "# HELP cybershark_http_requests_total Total HTTP API requests served",
        "# TYPE cybershark_http_requests_total counter",
        f"cybershark_http_requests_total {req_total}",
        "# HELP cybershark_http_5xx_total Total HTTP 5xx server responses",
        "# TYPE cybershark_http_5xx_total counter",
        f"cybershark_http_5xx_total {err_5xx}",
        "# HELP cybershark_http_latency_ms_sum Cumulative HTTP request duration in ms",
        "# TYPE cybershark_http_latency_ms_sum counter",
        f"cybershark_http_latency_ms_sum {lat_sum}",
    ]
    return Response(content="\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")
