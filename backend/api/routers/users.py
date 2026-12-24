"""Tenant-scoped IAM. All access edits including legacy role/status routes use one policy writer."""

import datetime
import json
import re
import secrets
import string
import uuid
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import (
    UserModel,
    AuditEntryModel,
    SessionModel,
    TrustedDeviceModel,
    OrganizationModel,
    UserEmailModel,
    UserRoleAssignmentModel,
    PermissionModel,
    PasswordResetRequestModel,
)
from backend.api.deps import (
    canonical_role,
    get_current_tenant_id,
    require_permission,
    ROLE_PERMISSIONS,
    ADMIN_ROLES,
    ADMIN_ONLY,
    ALL_PERMISSIONS,
    hash_password,
    policy,
    effective_permissions,
)
from backend.engine.audit_logger import log_audit_event

router = APIRouter(
    tags=["User & RBAC Management"], dependencies=[Depends(require_permission("MANAGE_USERS"))]
)
DB = Depends(get_db)
ADMIN = Depends(require_permission("MANAGE_USERS"))
TENANT = Depends(get_current_tenant_id)
Status = Literal["ACTIVE", "SUSPENDED", "LOCKED"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class StatusUpdateRequest(Strict):
    status: Status


class AdminResetPasswordRequest(Strict):
    newPassword: str


class AdminUserUpdateRequest(Strict):
    newUserId: str | None = None
    name: str | None = Field(None, max_length=128)
    email: str | None = Field(None, max_length=128)
    password: str | None = None
    role: str | None = None
    status: Status | None = None
    department: str | None = Field(None, max_length=128)


class CreateUserRequest(Strict):
    userId: str | None = None
    name: str = Field(min_length=1, max_length=128)
    email: str = Field(max_length=128)
    password: str
    role: str = "L1_ANALYST"
    department: str = Field("Security Operations", max_length=128)


class Change(Strict):
    revision: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=4, max_length=300)


class AccessChange(Change):
    grant: set[str]
    deny: set[str]
    role: str | None = None
    status: Status | None = None


def target(db, actor, tenant, uid, *, edit=True):
    user = db.query(UserModel).filter_by(id=uid, org_id=tenant).first()
    if not user:
        raise HTTPException(404, "User not found in selected organization")
    if edit:
        if actor.id == uid:
            raise HTTPException(400, "Another administrator must manage your account")
        if canonical_role(actor.role) != "SUPER_ADMIN" and canonical_role(user.role) in ADMIN_ROLES:
            raise HTTPException(403, "Only a super administrator may manage another administrator")
    return user


def validate_role(actor, role, grant):
    if role not in ROLE_PERMISSIONS:
        raise HTTPException(400, "Unknown role")
    if grant & ADMIN_ONLY:
        raise HTTPException(403, "Administrative authority requires an administrator role")
    if role in {"AUDITOR", "EMPLOYEE"}:
        from backend.api.deps import WRITE_PERMISSIONS

        restricted = set(WRITE_PERMISSIONS) | {"SOAR_REQUEST_ACTION", "REVIEW_ALERTS"}
        if grant & restricted:
            raise HTTPException(403, "Assign an operational role before granting write access")
    if canonical_role(actor.role) != "SUPER_ADMIN":
        if role in ADMIN_ROLES or (set(ROLE_PERMISSIONS[role]) | grant) - effective_permissions(actor):
            raise HTTPException(403, "Cannot delegate a role or permission beyond your own authority")


def validate_email(db, email):
    email = email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise HTTPException(400, "Invalid email")
    if (
        db.query(UserModel).filter(func.lower(UserModel.email) == email).first()
        or db.query(UserEmailModel).filter(func.lower(UserEmailModel.email) == email).first()
    ):
        raise HTTPException(400, "Email already in use")
    return email


def password_hash(password):
    if not 8 <= len(password.strip()) <= 256:
        raise HTTPException(400, "Use 8 to 256 characters")
    return hash_password(password)


def invalidate(db, user):
    return (
        db.query(SessionModel).filter_by(user_id=user.id, is_revoked=False).update({"is_revoked": True})
    )


def audit(db, actor, user, action, **meta):
    # log_audit_event commits the pending change and its chain entry together.
    log_audit_event(
        db,
        actor.name,
        actor.role,
        action,
        "USER",
        user.id,
        status="SUCCESS",
        org_id=user.org_id,
        metadata=dict(actorId=actor.id, userUuid=user.user_uuid, **meta),
    )


def history(db, user):
    rows = (
        db.query(AuditEntryModel)
        .filter_by(org_id=user.org_id, entity_id=user.id, entity_type="USER")
        .filter(AuditEntryModel.action.in_(["ACCESS_CHANGE", "ACCESS_RESTORE"]))
        .order_by(AuditEntryModel.timestamp.desc())
        .limit(30)
    )
    for row in rows:
        meta = json.loads(row.metadata_json)
        if meta.get("userUuid") == user.user_uuid:
            yield dict(
                id=row.id,
                at=row.timestamp.isoformat() + "Z",
                actor=meta["actorId"],
                reason=meta["reason"],
                before=meta["before"],
                after=meta["after"],
                action=row.action,
            )


def describe(db, user, actor):
    from backend.api.deps import WRITE_PERMISSIONS

    return {
        **policy(user),
        "effective": sorted(effective_permissions(user)),
        "writePermissions": sorted(set(WRITE_PERMISSIONS) | {"SOAR_REQUEST_ACTION", "REVIEW_ALERTS"}),
        "catalog": sorted(ALL_PERMISSIONS),
        "defaults": ROLE_PERMISSIONS,
        "delegable": sorted(effective_permissions(actor) - ADMIN_ONLY),
        "history": list(history(db, user)),
    }


def apply_access(db, actor, user, change, restore_id=None):
    before = policy(user)
    if change.revision != before["revision"]:
        raise HTTPException(409, "Policy changed. Reload before editing.")
    if len(change.reason.strip()) < 4:
        raise HTTPException(400, "Specify a reason for this access change")
    role = canonical_role(change.role or user.role)
    state = change.status or user.status
    grant, deny = change.grant, change.deny
    if (grant | deny) - ALL_PERMISSIONS or grant & deny:
        raise HTTPException(400, "Unknown or conflicting permissions")
    if role == "SUPER_ADMIN" and (grant or deny):
        raise HTTPException(
            400, "Change this super administrator's role before restricting individual permissions"
        )
    validate_role(actor, role, grant)
    if canonical_role(actor.role) != "SUPER_ADMIN" and (
        set(before["deny"]) - deny
    ) - effective_permissions(actor):
        raise HTTPException(403, "Cannot restore permissions beyond your authority")
    data = dict(grant=sorted(grant), deny=sorted(deny), revision=uuid.uuid4().hex)
    # Compare and swap prevents lost updates, including on SQLite where FOR UPDATE is ignored.
    count = (
        db.query(UserModel)
        .filter_by(
            id=user.id,
            user_uuid=user.user_uuid,
            org_id=user.org_id,
            permissions=user.permissions,
            role=user.role,
            status=user.status,
        )
        .update(
            {"permissions": json.dumps(data), "role": role, "status": state}, synchronize_session=False
        )
    )
    if count != 1:
        db.rollback()
        raise HTTPException(409, "Concurrent change. Reload before editing.")
    db.refresh(user)
    if before["role"] == "SUPER_ADMIN" and (role != "SUPER_ADMIN" or state != "ACTIVE"):
        active = (
            db.query(UserModel).filter_by(role="SUPER_ADMIN", status="ACTIVE").with_for_update().all()
        )
        if not active:
            db.rollback()
            raise HTTPException(400, "Keep one active super administrator")
    if before["role"] != role:
        db.query(UserRoleAssignmentModel).filter_by(user_id=user.id).delete()
        db.add(UserRoleAssignmentModel(user_id=user.id, role_id=role, assigned_by=actor.id))
    if state != "ACTIVE":
        invalidate(db, user)
    audit(
        db,
        actor,
        user,
        "ACCESS_RESTORE" if restore_id else "ACCESS_CHANGE",
        reason=change.reason.strip(),
        before=before,
        after=policy(user),
        restoredFrom=restore_id,
    )


@router.get("/users")
def list_users(db: Session = DB, tenant: str = TENANT):
    return [u.to_dict() for u in db.query(UserModel).filter_by(org_id=tenant).order_by(UserModel.id)]


@router.get("/users/generate-password")
def generate_secure_password():
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return {
        "generatedPassword": "".join(secrets.choice(alphabet) for _ in range(20)),
        "policy": "RANDOM_20",
    }


@router.post("/users")
def create_user(
    req: CreateUserRequest, db: Session = DB, actor: UserModel = ADMIN, tenant: str = TENANT
):
    uid = req.userId.strip() if req.userId else f"CSDSUSR_{uuid.uuid4().hex[:10].upper()}"
    if not re.fullmatch(r"[a-zA-Z0-9_-]{3,64}", uid) or uid.lower() == "generate-password":
        raise HTTPException(400, "Invalid or reserved User ID")
    role = canonical_role(req.role)
    validate_role(actor, role, set())
    if not db.query(OrganizationModel).filter_by(id=tenant, status="ACTIVE").first():
        raise HTTPException(400, "Select an active organization")
    if db.query(UserModel).filter(func.lower(UserModel.id) == uid.lower()).first():
        raise HTTPException(400, "User ID already assigned")
    email = validate_email(db, req.email)
    user = UserModel(
        id=uid,
        org_id=tenant,
        name=req.name.strip(),
        email=email,
        role=role,
        status="ACTIVE",
        department=req.department.strip(),
        password_hash=password_hash(req.password),
        permissions="[]",
    )
    db.add(user)
    db.flush()
    db.add(UserEmailModel(user_id=uid, email=email, is_primary=True, is_verified=True))
    db.add(UserRoleAssignmentModel(user_id=uid, role_id=role, assigned_by=actor.id))
    audit(db, actor, user, "ADMIN_CREATE_USER", role=role)
    return user.to_dict()


@router.get("/users/{user_id}")
def get_user(user_id: str, db: Session = DB, actor: UserModel = ADMIN, tenant: str = TENANT):
    return target(db, actor, tenant, user_id, edit=False).to_dict()


@router.get("/users/{user_id}/access")
def get_access(user_id: str, db: Session = DB, actor: UserModel = ADMIN, tenant: str = TENANT):
    return describe(db, target(db, actor, tenant, user_id, edit=False), actor)


@router.put("/users/{user_id}/access")
def put_access(
    user_id: str, req: AccessChange, db: Session = DB, actor: UserModel = ADMIN, tenant: str = TENANT
):
    user = target(db, actor, tenant, user_id)
    apply_access(db, actor, user, req)
    return describe(db, user, actor)


@router.post("/users/{user_id}/access/{entry_id}/rollback")
def rollback(
    user_id: str,
    entry_id: str,
    req: Change,
    db: Session = DB,
    actor: UserModel = ADMIN,
    tenant: str = TENANT,
):
    user = target(db, actor, tenant, user_id)
    entry = next((h for h in history(db, user) if h["id"] == entry_id), None)
    if not entry:
        raise HTTPException(404, "No matching access change in recent history")
    change = AccessChange(**{**entry["before"], **req.model_dump()})
    apply_access(db, actor, user, change, entry_id)
    return describe(db, user, actor)


def reset(db, user, password):
    user.password_hash = password_hash(password)
    user.password_changed_at = datetime.datetime.now(datetime.timezone.utc)
    invalidate(db, user)
    db.query(PasswordResetRequestModel).filter_by(user_id=user.id).delete()


@router.patch("/users/{user_id}")
@router.put("/users/{user_id}")
def modify(
    user_id: str,
    req: AdminUserUpdateRequest,
    db: Session = DB,
    actor: UserModel = ADMIN,
    tenant: str = TENANT,
):
    user = target(db, actor, tenant, user_id)
    if req.newUserId and req.newUserId.strip() != user.id:
        raise HTTPException(400, "User IDs are permanent to preserve audit and ownership records")
    if req.name and req.name.strip():
        user.name = req.name.strip()
    if req.department and req.department.strip():
        user.department = req.department.strip()
    if req.email and req.email.strip().lower() != user.email:
        user.email = validate_email(db, req.email)
        primary = db.query(UserEmailModel).filter_by(user_id=user.id, is_primary=True).first()
        if primary:
            primary.email = user.email
        else:
            db.add(UserEmailModel(user_id=user.id, email=user.email, is_primary=True))
    if req.password:
        reset(db, user, req.password)
    db.flush()
    before = policy(user)
    role = canonical_role(req.role or user.role)
    if role != before["role"] or (req.status and req.status != before["status"]):
        apply_access(
            db,
            actor,
            user,
            AccessChange(
                role=role,
                status=req.status,
                revision=before["revision"],
                grant=[] if role != before["role"] else before["grant"],
                deny=[] if role == "SUPER_ADMIN" else before["deny"],
                reason="Administrative role or status change",
            ),
        )
    else:
        audit(db, actor, user, "ADMIN_UPDATE_USER", fields=sorted(req.model_fields_set))
    return user.to_dict()


@router.patch("/users/{user_id}/status")
def update_status(
    user_id: str,
    req: StatusUpdateRequest,
    db: Session = DB,
    actor: UserModel = ADMIN,
    tenant: str = TENANT,
):
    return modify(user_id, AdminUserUpdateRequest(status=req.status), db, actor, tenant)


@router.post("/users/{user_id}/reset-password")
def admin_reset(
    user_id: str,
    req: AdminResetPasswordRequest,
    db: Session = DB,
    actor: UserModel = ADMIN,
    tenant: str = TENANT,
):
    user = target(db, actor, tenant, user_id)
    reset(db, user, req.newPassword)
    audit(db, actor, user, "ADMIN_RESET_USER_PASSWORD")
    return {"success": True, "message": "Password reset. Active sessions revoked."}


@router.post("/users/{user_id}/revoke-sessions")
def revoke_sessions(user_id: str, db: Session = DB, actor: UserModel = ADMIN, tenant: str = TENANT):
    user = target(db, actor, tenant, user_id)
    count = invalidate(db, user)
    audit(db, actor, user, "ADMIN_FORCE_LOGOUT", revokedCount=count)
    return {"success": True, "revokedSessions": count, "message": f"Revoked {count} active sessions."}


@router.get("/users/{user_id}/sessions")
def sessions(user_id: str, db: Session = DB, actor: UserModel = ADMIN, tenant: str = TENANT):
    user = target(db, actor, tenant, user_id, edit=False)
    return [row.to_dict() for row in db.query(SessionModel).filter_by(user_id=user.id, org_id=tenant)]


@router.get("/users/{user_id}/devices")
def devices(user_id: str, db: Session = DB, actor: UserModel = ADMIN, tenant: str = TENANT):
    user = target(db, actor, tenant, user_id, edit=False)
    return [row.to_dict() for row in db.query(TrustedDeviceModel).filter_by(user_id=user.id)]


@router.delete("/users/{user_id}/devices/{device_id}")
def revoke_device(
    user_id: str, device_id: str, db: Session = DB, actor: UserModel = ADMIN, tenant: str = TENANT
):
    user = target(db, actor, tenant, user_id)
    device = db.query(TrustedDeviceModel).filter_by(id=device_id, user_id=user.id).first()
    if not device:
        raise HTTPException(404, "Device not found")
    device.is_revoked = True
    count = invalidate(db, user)
    audit(db, actor, user, "ADMIN_REVOKE_DEVICE", deviceId=device_id, revokedCount=count)
    return {"success": True, "message": "Device trust and account sessions revoked."}


@router.delete("/users/{user_id}")
def delete_user(user_id: str, db: Session = DB, actor: UserModel = ADMIN, tenant: str = TENANT):
    user = target(db, actor, tenant, user_id)
    if actor.role != "SUPER_ADMIN":
        raise HTTPException(403, "Only a super administrator may delete users")
    for model in (
        SessionModel,
        TrustedDeviceModel,
        UserEmailModel,
        UserRoleAssignmentModel,
        PasswordResetRequestModel,
    ):
        db.query(model).filter_by(user_id=user_id).delete()
    db.delete(user)
    audit(db, actor, user, "ADMIN_DELETE_USER")
    return {"status": "deleted", "userId": user_id}


@router.get("/roles")
def list_roles():
    return [
        dict(id=role, name=role.replace("_", " ").title(), permissions=perms)
        for role, perms in ROLE_PERMISSIONS.items()
    ]


class TemporaryAccessGrantRequest(BaseModel):
    permissionCode: str
    reason: str
    expiresInMinutes: int = 60
    approvedBy: Optional[str] = None


@router.get("/users/{user_id}/temporary-access")
def list_temporary_access_grants(
    user_id: str,
    db: Session = DB,
    actor: UserModel = ADMIN,
    tenant: str = TENANT,
):
    from backend.database.models import TemporaryAccessGrantModel

    user = target(db, actor, tenant, user_id, edit=False)
    rows = (
        db.query(TemporaryAccessGrantModel)
        .filter_by(user_id=user.id, org_id=tenant)
        .order_by(TemporaryAccessGrantModel.created_at.desc())
        .all()
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    out = []
    for r in rows:
        d = r.to_dict()
        exp = r.expires_at.replace(tzinfo=datetime.timezone.utc) if r.expires_at and r.expires_at.tzinfo is None else r.expires_at
        d["active"] = bool(r.revoked_at is None and exp and exp > now)
        out.append(d)
    return out


@router.post("/users/{user_id}/temporary-access", status_code=201)
def grant_temporary_access(
    user_id: str,
    req: TemporaryAccessGrantRequest,
    db: Session = DB,
    actor: UserModel = ADMIN,
    tenant: str = TENANT,
):
    from backend.database.models import TemporaryAccessGrantModel
    from backend.api.deps import WRITE_PERMISSIONS

    user = target(db, actor, tenant, user_id)
    perm = (req.permissionCode or "").strip().upper()
    if perm not in ALL_PERMISSIONS:
        raise HTTPException(400, f"Unknown permission code: {perm}")
    if len((req.reason or "").strip()) < 4:
        raise HTTPException(400, "Specify a justification reason for temporary access")
    if not 5 <= int(req.expiresInMinutes) <= 10080:
        raise HTTPException(400, "expiresInMinutes must be between 5 and 10080 (7 days)")
    target_role = canonical_role(user.role)
    if target_role in {"AUDITOR", "EMPLOYEE"} and perm in (set(WRITE_PERMISSIONS) | {"SOAR_REQUEST_ACTION", "REVIEW_ALERTS"}):
        raise HTTPException(403, f"Read-only role '{target_role}' cannot receive temporary write permission '{perm}'")
    if perm in ADMIN_ONLY and target_role not in {"SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ADMINISTRATOR"}:
        raise HTTPException(403, f"Administrative permission '{perm}' requires an admin role")
    if canonical_role(actor.role) != "SUPER_ADMIN" and perm not in effective_permissions(actor):
        raise HTTPException(403, "Cannot delegate a permission beyond your own authority")

    now = datetime.datetime.now(datetime.timezone.utc)
    grant = TemporaryAccessGrantModel(
        id=f"TAG-{uuid.uuid4().hex[:8].upper()}",
        org_id=tenant,
        user_id=user.id,
        permission_code=perm,
        granted_by=actor.name or actor.email,
        approved_by=req.approvedBy or actor.name or actor.email,
        reason=req.reason.strip(),
        expires_at=now + datetime.timedelta(minutes=int(req.expiresInMinutes)),
    )
    db.add(grant)
    db.commit()
    db.refresh(grant)
    audit(
        db,
        actor,
        user,
        "TEMPORARY_ACCESS_GRANTED",
        grantId=grant.id,
        permissionCode=perm,
        expiresAt=grant.expires_at.isoformat(),
        reason=grant.reason,
    )
    out = grant.to_dict()
    out["active"] = True
    return out


@router.post("/users/{user_id}/temporary-access/{grant_id}/revoke")
def revoke_temporary_access(
    user_id: str,
    grant_id: str,
    db: Session = DB,
    actor: UserModel = ADMIN,
    tenant: str = TENANT,
):
    from backend.database.models import TemporaryAccessGrantModel

    user = target(db, actor, tenant, user_id)
    grant = db.query(TemporaryAccessGrantModel).filter_by(id=grant_id, user_id=user.id, org_id=tenant).first()
    if not grant:
        raise HTTPException(404, "Temporary access grant not found")
    grant.revoked_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    db.refresh(grant)
    audit(db, actor, user, "TEMPORARY_ACCESS_REVOKED", grantId=grant.id, permissionCode=grant.permission_code)
    out = grant.to_dict()
    out["active"] = False
    return out


@router.get("/permissions")
def permissions(db: Session = DB):
    return [p.to_dict() for p in db.query(PermissionModel) if p.code in ALL_PERMISSIONS]
