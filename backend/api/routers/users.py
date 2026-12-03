import datetime
import json
import secrets
import string
import uuid
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import (
    UserModel,
    AuditEntryModel,
    SessionModel,
    TrustedDeviceModel,
    RoleModel,
    PermissionModel,
    UserEmailModel,
    UserRoleAssignmentModel,
)
from backend.api.deps import (
    canonical_role,
    get_current_tenant_id,
    get_current_user,
    require_permission,
    require_role,
    ROLE_PERMISSIONS,
    hash_password,
    verify_tenant_access,
)
from backend.engine.audit_logger import log_audit_event

router = APIRouter(tags=["User & RBAC Management"])

class StatusUpdateRequest(BaseModel):
    status: str  # ACTIVE, SUSPENDED, LOCKED

class RoleUpdateRequest(BaseModel):
    role: str

class AdminResetPasswordRequest(BaseModel):
    newPassword: str

class AdminUserUpdateRequest(BaseModel):
    newUserId: Optional[str] = None
    name: Optional[str] = None
    email: Optional[str] = None
    password: Optional[str] = None
    role: Optional[str] = None
    status: Optional[str] = None
    department: Optional[str] = None

class CreateUserRequest(BaseModel):
    userId: Optional[str] = None
    name: str
    email: str
    password: str
    role: str = "L1_ANALYST"
    department: str = "Security Operations"

@router.get("/users", dependencies=[Depends(require_permission("MANAGE_USERS"))])
def list_users(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    if canonical_role(current_user.role) == "SUPER_ADMIN":
        users = db.query(UserModel).filter(UserModel.org_id == tenant_id).all() if tenant_id != current_user.org_id else db.query(UserModel).all()
    else:
        users = db.query(UserModel).filter(UserModel.org_id == tenant_id).all()
    return [u.to_dict() for u in users]


@router.post("/users", dependencies=[Depends(require_role(["SUPER_ADMIN", "ORG_ADMIN"]))])
def create_user(
    req: CreateUserRequest,
    db: Session = Depends(get_db),
    current_admin: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    uid = req.userId.strip() if req.userId else f"CSDSUSR_{uuid.uuid4().hex[:6].upper()}"
    email_clean = req.email.strip().lower()
    target_role = canonical_role(req.role)
    if canonical_role(current_admin.role) != "SUPER_ADMIN" and target_role == "SUPER_ADMIN":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only Super Admin may create Super Admin users")

    if db.query(UserModel).filter(UserModel.id == uid).first():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"User ID {uid} already exists")
    if db.query(UserModel).filter(UserModel.email == email_clean).first():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Email {req.email} already exists")
    if target_role not in ROLE_PERMISSIONS:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid role: {req.role}")
    if len(req.password.strip()) < 8:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Password must be at least 8 characters")

    now = datetime.datetime.now(datetime.timezone.utc)
    new_user = UserModel(
        id=uid,
        org_id=tenant_id,
        user_uuid=str(uuid.uuid4()),
        name=req.name.strip(),
        email=email_clean,
        password_hash=hash_password(req.password.strip()),
        role=target_role,
        department=req.department.strip(),
        status="ACTIVE",
        permissions=json.dumps(ROLE_PERMISSIONS[target_role]),
        password_changed_at=now,
    )
    db.add(new_user)
    db.add(UserEmailModel(
        user_id=uid,
        email=email_clean,
        is_primary=True,
        is_verified=True,
    ))
    db.add(UserRoleAssignmentModel(
        user_id=uid,
        role_id=target_role,
        assigned_by=current_admin.name,
    ))
    db.commit()
    db.refresh(new_user)
    log_audit_event(
        db,
        actor=current_admin.name,
        actor_role=current_admin.role,
        action="ADMIN_CREATE_USER",
        entity_type="USER",
        entity_id=uid,
        org_id=tenant_id,
        metadata={"name": req.name, "email": email_clean, "role": target_role},
        status="SUCCESS",
    )
    return new_user.to_dict()


@router.get("/users/{user_id}", dependencies=[Depends(require_permission("MANAGE_USERS"))])
def get_user_by_id(
    user_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if canonical_role(current_user.role) != "SUPER_ADMIN":
        verify_tenant_access(user.org_id, tenant_id)
    return user.to_dict()

@router.put("/users/{user_id}", dependencies=[Depends(require_role(["SUPER_ADMIN"]))])
@router.patch("/users/{user_id}", dependencies=[Depends(require_role(["SUPER_ADMIN"]))])
def admin_modify_user(
    user_id: str,
    req: AdminUserUpdateRequest,
    db: Session = Depends(get_db),
    current_admin: UserModel = Depends(get_current_user),
):
    user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    now = datetime.datetime.now(datetime.timezone.utc)

    # Protection: Prevent admin from demoting themselves or the last active Super Administrator
    if user.role == "SUPER_ADMIN" and req.role and req.role != "SUPER_ADMIN":
        active_admins = db.query(UserModel).filter(UserModel.role == "SUPER_ADMIN", UserModel.status == "ACTIVE").count()
        if active_admins <= 1:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot demote the last active System Administrator.")

    if current_admin.id == user.id and req.role and req.role != current_admin.role:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot alter your own administrative role level.")

    # 1. Update User ID if requested
    if req.newUserId and req.newUserId.strip() and req.newUserId.strip() != user.id:
        target_id = req.newUserId.strip()
        existing = db.query(UserModel).filter(UserModel.id == target_id).first()
        if existing:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"User ID '{target_id}' is already assigned")
        user.id = target_id

    # 2. Update Name
    if req.name is not None and req.name.strip():
        user.name = req.name.strip()

    # 3. Update Email
    if req.email is not None and req.email.strip():
        target_email = req.email.strip().lower()
        if target_email != user.email:
            existing_email = db.query(UserModel).filter(UserModel.email == target_email).first()
            if existing_email:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Email '{target_email}' is already in use")
            user.email = target_email
            # Update user_emails
            uem = db.query(UserEmailModel).filter(UserEmailModel.user_id == user.id, UserEmailModel.is_primary == True).first()
            if uem:
                uem.email = target_email
            else:
                db.add(UserEmailModel(user_id=user.id, email=target_email, is_primary=True, is_verified=True))

    # 4. Update Password with Argon2id re-hashing
    if req.password is not None and req.password.strip():
        if len(req.password.strip()) < 8:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Password must be at least 8 characters")
        user.password_hash = hash_password(req.password.strip())
        user.password_changed_at = now
        # Immediate session invalidation for this user
        db.query(SessionModel).filter(SessionModel.user_id == user.id).update({"is_revoked": True})

    # 5. Update Role and Permissions
    if req.role is not None and req.role.strip():
        if req.role not in ROLE_PERMISSIONS:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid role: {req.role}")
        user.role = req.role
        user.permissions = json.dumps(ROLE_PERMISSIONS[req.role])
        # Update role assignment
        ura = db.query(UserRoleAssignmentModel).filter(UserRoleAssignmentModel.user_id == user.id).first()
        if ura:
            ura.role_id = req.role
            ura.assigned_by = current_admin.name
            ura.assigned_at = now
        else:
            db.add(UserRoleAssignmentModel(user_id=user.id, role_id=req.role, assigned_by=current_admin.name))

    # 6. Update Status
    if req.status is not None and req.status.strip():
        new_status = req.status.strip().upper()
        if new_status not in ["ACTIVE", "SUSPENDED", "LOCKED"]:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid status")
        user.status = new_status
        if new_status in ["SUSPENDED", "LOCKED"]:
            db.query(SessionModel).filter(SessionModel.user_id == user.id).update({"is_revoked": True})

    # 7. Update Department
    if req.department is not None and req.department.strip():
        user.department = req.department.strip()

    db.commit()
    db.refresh(user)
    log_audit_event(
        db,
        actor=current_admin.name,
        actor_role=current_admin.role,
        action="ADMIN_UPDATE_USER",
        entity_type="USER",
        entity_id=user.id,
        org_id=user.org_id,
        metadata={"modifiedBy": current_admin.name, "targetUser": user.id, "role": user.role, "status": user.status},
        status="SUCCESS",
    )
    return user.to_dict()

@router.get("/users/generate-password", dependencies=[Depends(require_role(["SUPER_ADMIN"]))])
def generate_secure_password():
    chars = string.ascii_letters + string.digits + "!@#$%^&*"
    pw = "".join(secrets.choice(chars) for _ in range(16))
    return {"generatedPassword": pw, "policy": "ARGON2ID_COMPLIANT_16_CHARS"}

@router.post("/users/{user_id}/reset-password", dependencies=[Depends(require_role(["SUPER_ADMIN"]))])
def admin_reset_user_password(
    user_id: str,
    req: AdminResetPasswordRequest,
    db: Session = Depends(get_db),
    current_admin: UserModel = Depends(get_current_user),
):
    user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if len(req.newPassword.strip()) < 8:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Password must be at least 8 characters")

    now = datetime.datetime.now(datetime.timezone.utc)
    user.password_hash = hash_password(req.newPassword.strip())
    user.password_changed_at = now

    # Invalidate all active sessions for this user
    db.query(SessionModel).filter(SessionModel.user_id == user.id).update({"is_revoked": True})

    db.add(AuditEntryModel(
        actor=current_admin.name,
        actor_role=current_admin.role,
        action="ADMIN_RESET_USER_PASSWORD",
        entity_type="USER",
        entity_id=user.id,
        metadata_json=json.dumps({"targetUser": user.id, "resetBy": current_admin.name}),
        status="SUCCESS",
    ))
    db.commit()
    return {"success": True, "message": f"Password reset for user {user.id}. Active sessions revoked."}

@router.post("/users/{user_id}/revoke-sessions", dependencies=[Depends(require_role(["SUPER_ADMIN"]))])
def admin_revoke_user_sessions(
    user_id: str,
    db: Session = Depends(get_db),
    current_admin: UserModel = Depends(get_current_user),
):
    user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    revoked_count = db.query(SessionModel).filter(
        SessionModel.user_id == user.id,
        SessionModel.is_revoked == False,
    ).update({"is_revoked": True})

    db.add(AuditEntryModel(
        actor=current_admin.name,
        actor_role=current_admin.role,
        action="ADMIN_FORCE_LOGOUT",
        entity_type="USER_SESSION",
        entity_id=user.id,
        metadata_json=json.dumps({"revokedCount": revoked_count}),
        status="SUCCESS",
    ))
    db.commit()
    return {"success": True, "revokedSessions": revoked_count, "message": f"Revoked {revoked_count} active sessions."}

@router.get("/users/{user_id}/sessions", dependencies=[Depends(require_permission("MANAGE_USERS"))])
def get_user_sessions_admin(user_id: str, db: Session = Depends(get_db)):
    sessions = db.query(SessionModel).filter(SessionModel.user_id == user_id).order_by(SessionModel.created_at.desc()).all()
    return [s.to_dict() for s in sessions]

@router.get("/users/{user_id}/devices", dependencies=[Depends(require_permission("MANAGE_USERS"))])
def get_user_devices_admin(user_id: str, db: Session = Depends(get_db)):
    devices = db.query(TrustedDeviceModel).filter(TrustedDeviceModel.user_id == user_id).all()
    return [d.to_dict() for d in devices]

@router.delete("/users/{user_id}/devices/{device_id}", dependencies=[Depends(require_role(["SUPER_ADMIN"]))])
def admin_revoke_device(user_id: str, device_id: str, db: Session = Depends(get_db)):
    dev = db.query(TrustedDeviceModel).filter(TrustedDeviceModel.id == device_id, TrustedDeviceModel.user_id == user_id).first()
    if not dev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    dev.is_revoked = True
    db.commit()
    return {"success": True, "message": "Device revoked."}

@router.patch("/users/{user_id}/status", dependencies=[Depends(require_permission("MANAGE_USERS"))])
def update_user_status(user_id: str, req: StatusUpdateRequest, db: Session = Depends(get_db)):
    user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    user.status = req.status
    if req.status in ["SUSPENDED", "LOCKED"]:
        db.query(SessionModel).filter(SessionModel.user_id == user.id).update({"is_revoked": True})
    db.commit()
    return user.to_dict()

@router.delete("/users/{user_id}", dependencies=[Depends(require_role(["SUPER_ADMIN"]))])
def delete_user(user_id: str, db: Session = Depends(get_db), current_admin: UserModel = Depends(get_current_user)):
    if user_id == current_admin.id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot delete your own administrative account")
    user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if user.role == "SUPER_ADMIN":
        active_admins = db.query(UserModel).filter(UserModel.role == "SUPER_ADMIN", UserModel.status == "ACTIVE").count()
        if active_admins <= 1:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot delete the last active System Administrator.")

    # Clean up relational records
    db.query(SessionModel).filter(SessionModel.user_id == user_id).delete()
    db.query(TrustedDeviceModel).filter(TrustedDeviceModel.user_id == user_id).delete()
    db.query(UserEmailModel).filter(UserEmailModel.user_id == user_id).delete()
    db.query(UserRoleAssignmentModel).filter(UserRoleAssignmentModel.user_id == user_id).delete()
    db.delete(user)
    db.commit()
    log_audit_event(
        db,
        actor=current_admin.name,
        actor_role=current_admin.role,
        action="ADMIN_DELETE_USER",
        entity_type="USER",
        entity_id=user_id,
        org_id=user.org_id,
        metadata={"deletedUser": user_id, "deletedBy": current_admin.name},
        status="SUCCESS",
    )
    return {"status": "deleted", "userId": user_id}

@router.get("/roles")
def list_canonical_roles(db: Session = Depends(get_db)):
    roles = db.query(RoleModel).all()
    out = []
    for r in roles:
        d = r.to_dict()
        d["permissions"] = ROLE_PERMISSIONS.get(r.id, [])
        out.append(d)
    return out

@router.get("/permissions")
def list_permissions(db: Session = Depends(get_db)):
    perms = db.query(PermissionModel).all()
    return [p.to_dict() for p in perms]
