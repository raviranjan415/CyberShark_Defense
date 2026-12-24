import datetime
import json
import time
import threading
import uuid
import hashlib
from typing import Optional, List, Dict
from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import jwt
from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError
from sqlalchemy.orm import Session
from backend.config import settings
from backend.database.session import get_db
from backend.database.models import UserModel, SessionModel

security = HTTPBearer(auto_error=False)

# Argon2id Hasher (OWASP Recommended)
argon2_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=1,
    hash_len=32,
    type=Type.ID,
)

# In-memory Token Revocation Blacklist (set of JTI or token strings)
REVOKED_TOKENS: set = set()
revocation_lock = threading.RLock()

def revoke_token(token: str):
    with revocation_lock:
        REVOKED_TOKENS.add(token)

def is_token_revoked(token: str) -> bool:
    with revocation_lock:
        return token in REVOKED_TOKENS

# Brute-force & Rate Limiting State: IP -> list of timestamps
LOGIN_ATTEMPTS: Dict[str, List[float]] = {}
LOCKED_IPS: Dict[str, float] = {}
rate_limit_lock = threading.RLock()

def check_login_rate_limit(client_ip: str) -> bool:
    """Returns True if allowed, raises HTTPException 429 if locked out."""
    with rate_limit_lock:
        now = time.time()
        # Check if currently locked
        lockout_expiry = LOCKED_IPS.get(client_ip, 0)
        if now < lockout_expiry:
            remaining = int(lockout_expiry - now)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Too many failed login attempts. Client IP locked out for {remaining} seconds.",
            )

        # Clean old attempts (> 300s)
        attempts = LOGIN_ATTEMPTS.get(client_ip, [])
        attempts = [t for t in attempts if now - t < 300]
        LOGIN_ATTEMPTS[client_ip] = attempts
        return True

def record_failed_login(client_ip: str):
    with rate_limit_lock:
        now = time.time()
        attempts = LOGIN_ATTEMPTS.setdefault(client_ip, [])
        attempts.append(now)
        if len(attempts) >= 5:
            # Lock out for 15 minutes (900 seconds)
            LOCKED_IPS[client_ip] = now + 900
            LOGIN_ATTEMPTS[client_ip] = []

def record_successful_login(client_ip: str):
    with rate_limit_lock:
        LOGIN_ATTEMPTS.pop(client_ip, None)
        LOCKED_IPS.pop(client_ip, None)

def hash_password(password: str) -> str:
    """Hash password using Argon2id."""
    return argon2_hasher.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password strictly using Argon2id."""
    try:
        return argon2_hasher.verify(hashed_password, plain_password)
    except (VerifyMismatchError, Exception):
        return False

def create_access_token(data: dict, expires_delta: Optional[datetime.timedelta] = None) -> str:
    to_encode = data.copy()
    now = datetime.datetime.now(datetime.timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + datetime.timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire, "iat": now, "jti": str(uuid.uuid4()), "token_type": "access"})
    encoded_jwt = jwt.encode(to_encode, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)
    return encoded_jwt


def create_refresh_token(data: dict, expires_delta: Optional[datetime.timedelta] = None) -> str:
    to_encode = data.copy()
    now = datetime.datetime.now(datetime.timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + datetime.timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    to_encode.update({"exp": expire, "iat": now, "jti": str(uuid.uuid4()), "token_type": "refresh"})
    return jwt.encode(to_encode, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)

# Canonical Enterprise RBAC Permission Matrix (10 Canonical Roles)
ROLE_PERMISSIONS: Dict[str, List[str]] = {
    "SUPER_ADMIN": [
        "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS",
        "ASSIGN_INCIDENTS", "THREAT_HUNTING", "SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION",
        "VIEW_AUDIT", "VIEW_PROVENANCE", "MANAGE_USERS", "MANAGE_POLICIES",
        "MANAGE_SETTINGS", "MANAGE_CONNECTORS", "MANAGE_FORWARDERS", "GENERATE_REPORTS",
        "SEARCH", "VIEW_EVENTS", "EXPORT_EVENTS", "MANAGE_RULES", "APPROVE_RULES",
        "EXECUTE_PLAYBOOKS", "MANAGE_ORGANIZATIONS"
    ],
    "ORG_ADMIN": [
        "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS",
        "ASSIGN_INCIDENTS", "THREAT_HUNTING", "SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION",
        "VIEW_AUDIT", "VIEW_PROVENANCE", "MANAGE_USERS", "MANAGE_POLICIES",
        "MANAGE_SETTINGS", "MANAGE_CONNECTORS", "MANAGE_FORWARDERS", "GENERATE_REPORTS",
        "SEARCH", "VIEW_EVENTS", "EXPORT_EVENTS", "MANAGE_RULES", "APPROVE_RULES",
        "EXECUTE_PLAYBOOKS"
    ],
    "SECURITY_ADMINISTRATOR": [
        "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS",
        "ASSIGN_INCIDENTS", "THREAT_HUNTING", "SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION",
        "VIEW_AUDIT", "VIEW_PROVENANCE", "MANAGE_USERS", "MANAGE_POLICIES",
        "MANAGE_SETTINGS", "MANAGE_CONNECTORS", "MANAGE_FORWARDERS", "GENERATE_REPORTS",
        "SEARCH", "VIEW_EVENTS", "EXPORT_EVENTS", "MANAGE_RULES", "APPROVE_RULES",
        "EXECUTE_PLAYBOOKS"
    ],
    "SOC_MANAGER": [
        "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS",
        "ASSIGN_INCIDENTS", "THREAT_HUNTING", "SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION",
        "VIEW_AUDIT", "VIEW_PROVENANCE", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS",
        "EXPORT_EVENTS", "APPROVE_RULES", "EXECUTE_PLAYBOOKS"
    ],
    "DETECTION_ENGINEER": [
        "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "THREAT_HUNTING", "MANAGE_RULES",
        "SEARCH", "VIEW_EVENTS", "EXPORT_EVENTS", "GENERATE_REPORTS", "INVESTIGATE_INCIDENTS"
    ],
    "THREAT_HUNTER": [
        "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "THREAT_HUNTING", "SEARCH",
        "VIEW_EVENTS", "EXPORT_EVENTS", "INVESTIGATE_INCIDENTS", "GENERATE_REPORTS"
    ],
    "INCIDENT_RESPONDER": [
        "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS",
        "ASSIGN_INCIDENTS", "SOAR_EXECUTE_ACTION", "SEARCH", "VIEW_EVENTS",
        "EXPORT_EVENTS", "EXECUTE_PLAYBOOKS", "GENERATE_REPORTS"
    ],
    "L3_ANALYST": [
        "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS",
        "ASSIGN_INCIDENTS", "THREAT_HUNTING", "SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION",
        "VIEW_AUDIT", "VIEW_PROVENANCE", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS",
        "EXPORT_EVENTS", "EXECUTE_PLAYBOOKS"
    ],
    "L2_ANALYST": [
        "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS",
        "ASSIGN_INCIDENTS", "THREAT_HUNTING", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS",
        "EXPORT_EVENTS", "SOAR_EXECUTE_ACTION"
    ],
    "L1_ANALYST": [
        "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS"
    ],
    "AUDITOR": [
        "VIEW_ALERTS", "VIEW_AUDIT", "VIEW_PROVENANCE", "VIEW_LOGS", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS"
    ],
    "EMPLOYEE": [
        "VIEW_LOGS"
    ],
}

for _role, _permissions in ROLE_PERMISSIONS.items():
    if _role not in {"AUDITOR", "EMPLOYEE"}:
        _permissions.extend(["REVIEW_ALERTS", "SOAR_REQUEST_ACTION"])


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db),
) -> UserModel:
    if not credentials:
        raise HTTPException(401, "Authentication required")
    token = credentials.credentials
    if is_token_revoked(token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked. Please log in again.",
        )

    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
        if payload.get("token_type") == "refresh":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token cannot be used as access token")
        user_id: str = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token payload")
    except HTTPException:
        raise
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has expired. Please re-authenticate.")
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Could not validate credentials")

    user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account does not exist")
    if user.status != "ACTIVE":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is deactivated or suspended")

    # Authoritative session revocation check in database
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    active = db.query(SessionModel).filter_by(
        id=payload.get("sid"), user_id=user.id, org_id=user.org_id,
        token_hash=token_hash, is_revoked=False,
    ).filter(SessionModel.expires_at > datetime.datetime.now(datetime.timezone.utc)).first()
    if not active or payload.get("token_type") != "access":
        raise HTTPException(401, "Session revoked or rotated. Please sign in again.")

    # Invalidate session if password was changed after token was issued
    token_iat = payload.get("iat")
    if user.password_changed_at and token_iat:
        if token_iat < (user.password_changed_at.replace(tzinfo=datetime.timezone.utc).timestamp() - 2):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session invalidated due to password change. Please log in again.",
            )

    return user

ROLE_ALIASES: Dict[str, str] = {
    "SOC_ANALYST_L1": "L1_ANALYST", "SOC_ANALYST_L2": "L2_ANALYST",
    "SOC_ANALYST_L3": "L3_ANALYST", "SOC_LEAD": "SOC_MANAGER", "READ_ONLY": "AUDITOR",
    "PLATFORM_ADMINISTRATOR": "SUPER_ADMIN",
    "PLATFORMADMINISTRATOR": "SUPER_ADMIN",
    "SUPERADMIN": "SUPER_ADMIN",
    "SUPER_ADMIN": "SUPER_ADMIN",
    "ORGADMIN": "ORG_ADMIN",
    "ORG_ADMIN": "ORG_ADMIN",
    "SECURITYADMINISTRATOR": "SECURITY_ADMINISTRATOR",
    "SECURITY_ADMINISTRATOR": "SECURITY_ADMINISTRATOR",
    "SOCMANAGER": "SOC_MANAGER",
    "SOC_MANAGER": "SOC_MANAGER",
    "DETECTIONENGINEER": "DETECTION_ENGINEER",
    "DETECTION_ENGINEER": "DETECTION_ENGINEER",
    "THREATHUNTER": "THREAT_HUNTER",
    "THREAT_HUNTER": "THREAT_HUNTER",
    "INCIDENTRESPONDER": "INCIDENT_RESPONDER",
    "INCIDENT_RESPONDER": "INCIDENT_RESPONDER",
    "INCIDENT_RESPONSE_MANAGER": "INCIDENT_RESPONDER",
    "INCIDENTRESPONSEMANAGER": "INCIDENT_RESPONDER",
    "L3ANALYST": "L3_ANALYST",
    "L3_ANALYST": "L3_ANALYST",
    "L2ANALYST": "L2_ANALYST",
    "L2_ANALYST": "L2_ANALYST",
    "L1ANALYST": "L1_ANALYST",
    "L1_ANALYST": "L1_ANALYST",
    "READONLY": "AUDITOR",
    "READONLYAUDITOR": "AUDITOR",
    "COMPLIANCEAUDITOR": "AUDITOR",
    "AUDITOR": "AUDITOR",
}


def canonical_role(role: str) -> str:
    clean = (role or "").strip().upper().replace("-", "").replace(" ", "")
    return ROLE_ALIASES.get(clean, (role or "").strip().upper())


ALL_PERMISSIONS = frozenset(p for perms in ROLE_PERMISSIONS.values() for p in perms)
ADMIN_ROLES = {"SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ADMINISTRATOR"}
ADMIN_ONLY = {"MANAGE_USERS", "MANAGE_ORGANIZATIONS"}


def policy(user):
    # Legacy lists mix role defaults with extra grants. Keep known extras, never delegate IAM.
    role = canonical_role(user.role)
    try:
        data = json.loads(user.permissions or "[]")
        if isinstance(data, list):
            data = {"grant": sorted((set(data) & ALL_PERMISSIONS) - set(ROLE_PERMISSIONS.get(role, [])) - ADMIN_ONLY)}
        grant, deny = data.get("grant", []), data.get("deny", [])
        if not isinstance(grant, list) or not isinstance(deny, list):
            raise ValueError
        if (set(grant) | set(deny)) - ALL_PERMISSIONS:
            raise ValueError
        return dict(role=role, status=user.status, grant=sorted(set(grant)), deny=sorted(set(deny)),
                    revision=data.get("revision", "initial"))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(403, "Invalid access policy. Contact an administrator.")


def _active_temporary_permissions(user) -> set[str]:
    user_id = getattr(user, "id", None)
    org_id = getattr(user, "org_id", None)
    if not user_id:
        return set()
    try:
        from backend.database.session import SessionLocal
        from backend.database.models import TemporaryAccessGrantModel

        now = datetime.datetime.now(datetime.timezone.utc)
        db = SessionLocal()
        try:
            rows = (
                db.query(TemporaryAccessGrantModel)
                .filter(
                    TemporaryAccessGrantModel.user_id == user_id,
                    TemporaryAccessGrantModel.org_id == org_id,
                    TemporaryAccessGrantModel.revoked_at.is_(None),
                )
                .all()
            )
            granted: set[str] = set()
            for r in rows:
                exp = r.expires_at
                if exp is None:
                    continue
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=datetime.timezone.utc)
                if exp > now and r.permission_code in ALL_PERMISSIONS:
                    granted.add(r.permission_code)
            return granted
        finally:
            db.close()
    except Exception:
        return set()


def effective_permissions(user):
    state = policy(user)
    role = state["role"]
    if role not in ROLE_PERMISSIONS or state["status"] != "ACTIVE":
        return set()
    temp_grants = _active_temporary_permissions(user)
    allowed = (set(ROLE_PERMISSIONS[role]) | set(state["grant"]) | temp_grants) - set(state["deny"])
    if role not in ADMIN_ROLES:
        allowed -= ADMIN_ONLY
    if role in {"AUDITOR", "EMPLOYEE"}:
        allowed -= set(WRITE_PERMISSIONS) | {"SOAR_REQUEST_ACTION","REVIEW_ALERTS"}
    if role != "SUPER_ADMIN":
        allowed.discard("MANAGE_ORGANIZATIONS")
    return allowed


def require_permission(permission: str):
    def permission_checker(current_user: UserModel = Depends(get_current_user)):
        if permission in effective_permissions(current_user):
            return current_user
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Forbidden: Insufficient privileges. Required permission '{permission}' not granted.",
        )
    return permission_checker


def require_any_permission(*permissions: str):
    """Grants access when the caller holds AT LEAST ONE of the permissions."""
    def any_permission_checker(current_user: UserModel = Depends(get_current_user)):
        if effective_permissions(current_user).intersection(permissions):
            return current_user
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Forbidden: Insufficient privileges. One of {sorted(permissions)} is required.",
        )
    return any_permission_checker


WRITE_PERMISSIONS = (
    "INVESTIGATE_INCIDENTS", "MANAGE_RULES", "APPROVE_RULES", "MANAGE_CONNECTORS", "MANAGE_FORWARDERS", "MANAGE_SETTINGS",
    "MANAGE_POLICIES", "MANAGE_ORGANIZATIONS", "MANAGE_USERS", "SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION",
    "EXECUTE_PLAYBOOKS", "ASSIGN_INCIDENTS", "THREAT_HUNTING",
)
# POST endpoints that only *read* (query/analysis) and therefore stay available to read-only roles such as AUDITOR.
_READ_ONLY_POST_SUFFIXES = ("/mitre/map", "/ueba/analyze")


def require_write_access(request: Request, current_user: UserModel = Depends(get_current_user)):
    """Segregation of duties: read-only roles (AUDITOR, L1, EMPLOYEE) can never create/modify/delete security data."""
    path = request.url.path
    perms = effective_permissions(current_user)
    if "/investigations" in path:
        needed = "GENERATE_REPORTS" if "/inventory-reports" in path else "INVESTIGATE_INCIDENTS"
        if needed not in perms:
            raise HTTPException(403, f"Requires {needed}")
    if request.method in ("GET", "HEAD", "OPTIONS") or path.endswith(_READ_ONLY_POST_SUFFIXES):
        return current_user
    if canonical_role(current_user.role) in {"AUDITOR", "EMPLOYEE"}:
        raise HTTPException(403, "Read-only role")
    for prefix, permission in (("/assets", "INVESTIGATE_INCIDENTS"), ("/vulnerabilities", "INVESTIGATE_INCIDENTS"),
                               ("/mitre/mappings", "MANAGE_RULES"), ("/evidence", "INVESTIGATE_INCIDENTS"),
                               ("/detections/feedback", "REVIEW_ALERTS")):
        if path.startswith(settings.API_V1_STR + prefix) and permission not in perms:
            raise HTTPException(403, f"Requires {permission}")
    if perms.intersection(WRITE_PERMISSIONS + ("VIEW_ALERTS",)):
        return current_user
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Forbidden: this role is read-only and cannot modify security data.",
    )


def require_role(allowed_roles: List[str]):
    """Enforces server-side role check."""
    allowed_norm = {canonical_role(r) for r in allowed_roles}
    def role_checker(current_user: UserModel = Depends(get_current_user)):
        if canonical_role(current_user.role) in allowed_norm:
            return current_user
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Forbidden: Role '{current_user.role}' not permitted for this operation.",
        )
    return role_checker

def get_current_tenant_id(
    request: Request,
    current_user: UserModel = Depends(get_current_user),
) -> str:
    """Extracts tenant organization ID. Super admins can inspect other orgs via X-Tenant-ID header."""
    if "MANAGE_ORGANIZATIONS" in effective_permissions(current_user):
        header_tenant = request.headers.get("X-Tenant-ID") or request.headers.get("x-tenant-id")
        if header_tenant:
            return header_tenant
    return getattr(current_user, "org_id", "ORG-CYBERSHARK") or "ORG-CYBERSHARK"

def verify_tenant_access(entity_org_id: str, tenant_id: str):
    """Enforces multi-tenant data boundary. Prevents cross-tenant leak."""
    if entity_org_id and entity_org_id != tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Multi-tenant boundary violation. Cross-organization access denied.",
        )

