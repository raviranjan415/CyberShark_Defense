import datetime
import uuid
import json
import hashlib
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, status, Request, Header
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import (
    UserModel,
    AuditEntryModel,
    SessionModel,
    TrustedDeviceModel,
    PasswordResetRequestModel,
    LoginAttemptModel,
    UserEmailModel,
)
from backend.api.deps import (
    verify_password,
    hash_password,
    create_access_token,
    get_current_user,
    check_login_rate_limit,
    record_failed_login,
    record_successful_login,
    revoke_token,
    ROLE_PERMISSIONS,
)

router = APIRouter(prefix="/auth", tags=["Authentication & Access Control"])

class LoginRequest(BaseModel):
    email: Optional[str] = None
    username: Optional[str] = None
    userId: Optional[str] = None
    identifier: Optional[str] = None
    password: str
    mfaCode: Optional[str] = None
    rememberDevice: Optional[bool] = False

class RegisterRequest(BaseModel):
    name: str
    email: str
    password: str
    department: str = "SOC Operations"

class PasswordResetRequest(BaseModel):
    email: str

class PasswordResetConfirmRequest(BaseModel):
    token: str
    newPassword: str

class PasswordChangeRequest(BaseModel):
    currentPassword: str
    newPassword: str

class BootstrapAdminRequest(BaseModel):
    bootstrapToken: str
    name: str
    email: str
    password: str

@router.post("/login")
def login(creds: LoginRequest, request: Request, db: Session = Depends(get_db)):
    try:
        client_ip = request.client.host if request.client else "127.0.0.1"
        
        # 1. Enforce IP-level brute-force rate limiting
        check_login_rate_limit(client_ip)

        # 2. Extract identifier (User ID or Email)
        identifier = (creds.identifier or creds.userId or creds.username or creds.email or "").strip()
        if not identifier:
            record_failed_login(client_ip)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User ID or registered email is required",
            )

        id_clean = identifier.strip()
        id_lower = id_clean.lower()

        # Look up by User ID or Email across users and alias emails
        user = db.query(UserModel).filter(
            (UserModel.id == id_clean) |
            (UserModel.id == id_clean.upper()) |
            (UserModel.email == id_lower)
        ).first()

        if not user:
            # Check secondary emails
            sec_email = db.query(UserEmailModel).filter(UserEmailModel.email == id_lower).first()
            if sec_email:
                user = db.query(UserModel).filter(UserModel.id == sec_email.user_id).first()

        # Dummy verification to prevent timing attacks if user does not exist
        if not user:
            record_failed_login(client_ip)
            try:
                db.add(LoginAttemptModel(
                    ip_address=client_ip,
                    identifier=id_clean,
                    status="FAILED",
                    failure_reason="USER_NOT_FOUND",
                ))
                db.commit()
            except Exception:
                db.rollback()
            verify_password("dummy_password", "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$P5E338N/N6N98g==")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
            )

        # 3. Check account lockout status
        now = datetime.datetime.now(datetime.timezone.utc)
        if user.locked_until:
            locked_until_dt = user.locked_until
            if locked_until_dt.tzinfo is None:
                locked_until_dt = locked_until_dt.replace(tzinfo=datetime.timezone.utc)
            if locked_until_dt > now:
                remaining = int((locked_until_dt - now).total_seconds())
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Account locked due to consecutive failed attempts. Try again in {remaining} seconds.",
                )

        # 4. Check account active status
        if user.status != "ACTIVE":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is deactivated or suspended. Contact security administrator.",
            )

        # 5. Strict Argon2id Password Verification (Zero mock / zero hardcoded bypasses)
        is_valid = verify_password(creds.password, user.password_hash)
        if not is_valid:
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            if user.failed_login_attempts >= 5:
                user.locked_until = now + datetime.timedelta(minutes=15)
            
            try:
                db.add(LoginAttemptModel(
                    ip_address=client_ip,
                    identifier=user.id,
                    status="FAILED",
                    failure_reason="INVALID_PASSWORD",
                ))
                db.commit()
            except Exception:
                db.rollback()
            record_failed_login(client_ip)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
            )

        # 5B. Enforce RFC 6238 TOTP MFA if enabled on user account
        if user.mfa_enabled and user.mfa_secret:
            if not creds.mfaCode or not _verify_totp(user.mfa_secret, creds.mfaCode):
                record_failed_login(client_ip)
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Valid MFA authenticator code required",
                )

        # 6. Reset failed attempts on success
        record_successful_login(client_ip)
        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login = now

        # 7. Generate session and access token
        session_id = f"SES-{uuid.uuid4().hex[:12].upper()}"
        token = create_access_token({
            "sub": user.id,
            "email": user.email,
            "role": user.role,
            "org_id": user.org_id,
            "sid": session_id,
        })
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        expires_dt = now + datetime.timedelta(hours=8)

        db_session = SessionModel(
            id=session_id,
            user_id=user.id,
            org_id=user.org_id,
            token_hash=token_hash,
            ip_address=client_ip,
            user_agent=request.headers.get("user-agent", "SOC Console")[:250],
            is_revoked=False,
            expires_at=expires_dt,
            last_active=now,
        )
        db.add(db_session)

        # 8. Handle Trusted Device Registration
        if creds.rememberDevice:
            user_agent_header = request.headers.get("user-agent", "SOC Device")[:64]
            device_fp = f"{user.id}:{client_ip}:{user_agent_header}"
            dev_hash = hashlib.sha256(device_fp.encode("utf-8")).hexdigest()
            
            device = db.query(TrustedDeviceModel).filter(
                TrustedDeviceModel.user_id == user.id,
                (TrustedDeviceModel.device_fingerprint_hash == dev_hash) | (TrustedDeviceModel.device_token_hash == dev_hash),
            ).first()
            if not device:
                device = TrustedDeviceModel(
                    user_id=user.id,
                    device_token_hash=dev_hash,
                    device_name=f"Workstation ({client_ip})",
                    device_fingerprint=device_fp,
                    device_fingerprint_hash=dev_hash,
                    ip_address=client_ip,
                    user_agent=user_agent_header,
                    is_revoked=False,
                    expires_at=now + datetime.timedelta(days=30),
                )
                db.add(device)
            else:
                device.last_used = now
                device.last_used_at = now
                device.is_revoked = False

        # 9. Audit Event Registration
        db.add(LoginAttemptModel(
            ip_address=client_ip,
            identifier=user.id,
            status="SUCCESS",
            failure_reason=None,
        ))
        db.add(AuditEntryModel(
            actor=user.name or user.email,
            actor_role=user.role,
            action="USER_LOGIN",
            entity_type="USER_SESSION",
            entity_id=session_id,
            metadata_json=json.dumps({"ip": client_ip, "status": "SUCCESS"}),
            status="SUCCESS",
        ))
        db.commit()

        return {
            "user": user.to_dict(),
            "token": token,
            "accessToken": token,
            "sessionId": session_id,
            "expiresAt": expires_dt.isoformat(),
        }
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Authentication processing error: {str(e)}",
        )

@router.post("/register")
def register(data: RegisterRequest, db: Session = Depends(get_db)):
    if len(data.password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters long",
        )

    existing = db.query(UserModel).filter(UserModel.email == data.email.lower().strip()).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Registration could not be completed with the provided information.",
        )

    new_id = f"USR-{uuid.uuid4().hex[:6].upper()}"
    default_role = "L1_ANALYST"
    default_perms = ROLE_PERMISSIONS.get(default_role, ["VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY"])

    user = UserModel(
        id=new_id,
        user_uuid=str(uuid.uuid4()),
        name=data.name.strip(),
        email=data.email.lower().strip(),
        password_hash=hash_password(data.password),
        role=default_role,
        department=data.department.strip(),
        status="ACTIVE",
        permissions=json.dumps(default_perms),
        last_login=datetime.datetime.now(datetime.timezone.utc),
    )
    db.add(user)
    db.add(UserEmailModel(
        user_id=new_id,
        email=data.email.lower().strip(),
        is_primary=True,
        is_verified=True,
    ))
    db.commit()

    session_id = f"SES-{uuid.uuid4().hex[:12].upper()}"
    token = create_access_token({"sub": user.id, "email": user.email, "role": user.role, "sid": session_id})
    return {
        "user": user.to_dict(),
        "token": token,
        "accessToken": token,
        "expiresAt": (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=8)).isoformat(),
    }

@router.post("/change-password")
def change_password(
    req: PasswordChangeRequest,
    current_user: UserModel = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not verify_password(req.currentPassword, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )

    if len(req.newPassword) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be at least 8 characters long.",
        )

    now = datetime.datetime.now(datetime.timezone.utc)
    current_user.password_hash = hash_password(req.newPassword)
    current_user.password_changed_at = now

    # Invalidate all active sessions for this user in the database
    db.query(SessionModel).filter(SessionModel.user_id == current_user.id).update({"is_revoked": True})

    db.add(AuditEntryModel(
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="USER_PASSWORD_CHANGE",
        entity_type="USER",
        entity_id=current_user.id,
        metadata_json=json.dumps({"status": "SUCCESS"}),
        status="SUCCESS",
    ))
    db.commit()
    return {"success": True, "message": "Password updated successfully. Other active sessions have been revoked."}

@router.post("/forgot-password")
def forgot_password(req: PasswordResetRequest, db: Session = Depends(get_db)):
    user = db.query(UserModel).filter(UserModel.email == req.email.lower().strip()).first()
    if user:
        raw_token = f"PRT_{uuid.uuid4().hex}_{uuid.uuid4().hex[:8]}"
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
        
        db.add(PasswordResetRequestModel(
            user_id=user.id,
            token_hash=token_hash,
            expires_at=expires_at,
            is_used=False,
        ))
        db.commit()

    return {
        "success": True,
        "message": f"If an account exists for {req.email}, a password reset verification link has been dispatched.",
    }

@router.post("/reset-password")
def reset_password(req: PasswordResetConfirmRequest, db: Session = Depends(get_db)):
    token_hash = hashlib.sha256(req.token.encode("utf-8")).hexdigest()
    now = datetime.datetime.now(datetime.timezone.utc)

    reset_req = db.query(PasswordResetRequestModel).filter(
        PasswordResetRequestModel.token_hash == token_hash,
        PasswordResetRequestModel.is_used == False,
    ).first()

    if not reset_req:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired reset token.")

    exp_dt = reset_req.expires_at
    if exp_dt.tzinfo is None:
        exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
    if exp_dt < now:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Password reset token has expired.")

    if len(req.newPassword) < 8:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Password must be at least 8 characters long.")

    user = db.query(UserModel).filter(UserModel.id == reset_req.user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User account not found.")

    user.password_hash = hash_password(req.newPassword)
    user.password_changed_at = now
    reset_req.is_used = True

    # Invalidate active sessions
    db.query(SessionModel).filter(SessionModel.user_id == user.id).update({"is_revoked": True})

    db.add(AuditEntryModel(
        actor=user.name or user.email,
        actor_role=user.role,
        action="USER_PASSWORD_RESET",
        entity_type="USER",
        entity_id=user.id,
        metadata_json=json.dumps({"status": "SUCCESS"}),
        status="SUCCESS",
    ))
    db.commit()
    return {"success": True, "message": "Password successfully reset. Please log in with your new credentials."}

@router.get("/sessions")
def get_user_sessions(current_user: UserModel = Depends(get_current_user), db: Session = Depends(get_db)):
    sessions = db.query(SessionModel).filter(
        SessionModel.user_id == current_user.id,
        SessionModel.is_revoked == False,
    ).order_by(SessionModel.created_at.desc()).all()
    return [s.to_dict() for s in sessions]

@router.post("/sessions/{session_id}/revoke")
def revoke_user_session(
    session_id: str,
    current_user: UserModel = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sess = db.query(SessionModel).filter(SessionModel.id == session_id).first()
    if not sess:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    if sess.user_id != current_user.id and current_user.role != "SUPER_ADMIN":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot revoke another user's session")
    sess.is_revoked = True
    db.commit()
    return {"success": True, "message": "Session revoked."}

@router.get("/trusted-devices")
def get_trusted_devices(current_user: UserModel = Depends(get_current_user), db: Session = Depends(get_db)):
    devices = db.query(TrustedDeviceModel).filter(
        TrustedDeviceModel.user_id == current_user.id,
        TrustedDeviceModel.is_revoked == False,
    ).all()
    return [d.to_dict() for d in devices]

@router.delete("/trusted-devices/{device_id}")
def revoke_trusted_device(
    device_id: str,
    current_user: UserModel = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    dev = db.query(TrustedDeviceModel).filter(TrustedDeviceModel.id == device_id).first()
    if not dev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    if dev.user_id != current_user.id and current_user.role != "SUPER_ADMIN":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot revoke another user's device")
    dev.is_revoked = True
    db.commit()
    return {"success": True, "message": "Trusted device revoked."}

@router.get("/me")
def get_me(current_user: UserModel = Depends(get_current_user)):
    return current_user.to_dict()

@router.post("/logout")
def logout(
    authorization: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ")[1]
        revoke_token(token)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        db.query(SessionModel).filter(SessionModel.token_hash == token_hash).update({"is_revoked": True})
        db.commit()
    return {"success": True, "message": "Session invalidated and token revoked successfully."}

@router.post("/bootstrap-admin")
def bootstrap_admin(req: BootstrapAdminRequest, db: Session = Depends(get_db)):
    """One-time bootstrap endpoint to initialize first Super Administrator."""
    existing_admin = db.query(UserModel).filter(UserModel.role == "SUPER_ADMIN").first()
    if existing_admin:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrator already initialized.",
        )

    admin_user = UserModel(
        id=f"USR-{uuid.uuid4().hex[:6].upper()}",
        user_uuid=str(uuid.uuid4()),
        name=req.name.strip(),
        email=req.email.lower().strip(),
        password_hash=hash_password(req.password),
        role="SUPER_ADMIN",
        department="Security Administration",
        status="ACTIVE",
        permissions=json.dumps(ROLE_PERMISSIONS["SUPER_ADMIN"]),
        last_login=datetime.datetime.now(datetime.timezone.utc),
    )
    db.add(admin_user)
    db.commit()
    return {"success": True, "message": "First administrator successfully created."}

def _generate_totp_secret() -> str:
    import base64
    import secrets
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")

def _compute_totp(secret: str, counter: int) -> str:
    import base64
    import hmac
    import struct
    padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded.upper())
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{code % 1000000:06d}"

def _verify_totp(secret: str, code: str, window: int = 1) -> bool:
    import time
    if not code or not code.isdigit():
        return False
    now_step = int(time.time() // 30)
    return any(_compute_totp(secret, now_step + delta) == code.strip() for delta in range(-window, window + 1))

class MFACodeRequest(BaseModel):
    code: str

@router.post("/mfa/setup")
def setup_mfa(current_user: UserModel = Depends(get_current_user), db: Session = Depends(get_db)):
    secret = _generate_totp_secret()
    current_user.mfa_secret = secret
    db.commit()
    return {
        "secret": secret,
        "otpauthUrl": f"otpauth://totp/CyberShark:{current_user.email}?secret={secret}&issuer=CyberSharkDefense",
    }

@router.post("/mfa/enable")
def enable_mfa(req: MFACodeRequest, current_user: UserModel = Depends(get_current_user), db: Session = Depends(get_db)):
    if not current_user.mfa_secret or not _verify_totp(current_user.mfa_secret, req.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP verification code")
    current_user.mfa_enabled = True
    db.commit()
    return {"mfaEnabled": True}

@router.post("/mfa/disable")
def disable_mfa(req: MFACodeRequest, current_user: UserModel = Depends(get_current_user), db: Session = Depends(get_db)):
    if not current_user.mfa_secret or not _verify_totp(current_user.mfa_secret, req.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP verification code")
    current_user.mfa_enabled = False
    current_user.mfa_secret = None
    db.commit()
    return {"mfaEnabled": False}


class ApiKeyCreateRequest(BaseModel):
    name: str
    scopes: Optional[List[str]] = ["INGEST_EVENTS"]
    expiresInDays: Optional[int] = 90


@router.get("/api-keys")
def list_api_keys(
    current_user: UserModel = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    from backend.database.models import ApiKeyModel
    from backend.api.deps import ROLE_PERMISSIONS
    if current_user.role != "SUPER_ADMIN" and "MANAGE_SETTINGS" not in ROLE_PERMISSIONS.get(current_user.role, []):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="MANAGE_SETTINGS permission required")
    keys = db.query(ApiKeyModel).filter(ApiKeyModel.org_id == current_user.org_id).all()
    return [k.to_dict() for k in keys]


@router.post("/api-keys", status_code=status.HTTP_201_CREATED)
def create_api_key(
    req: ApiKeyCreateRequest,
    current_user: UserModel = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    import secrets
    from backend.database.models import ApiKeyModel
    from backend.api.deps import ROLE_PERMISSIONS
    if current_user.role != "SUPER_ADMIN" and "MANAGE_SETTINGS" not in ROLE_PERMISSIONS.get(current_user.role, []):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="MANAGE_SETTINGS permission required")

    raw_secret = f"csds_key_{secrets.token_hex(24)}"
    key_hash = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
    key_id = f"KEY-{uuid.uuid4().hex[:8].upper()}"
    now = datetime.datetime.now(datetime.timezone.utc)
    exp = now + datetime.timedelta(days=req.expiresInDays) if req.expiresInDays else None

    rec = ApiKeyModel(
        id=key_id,
        org_id=current_user.org_id,
        name=req.name.strip(),
        key_prefix=raw_secret[:15],
        key_hash=key_hash,
        scopes=json.dumps(req.scopes or ["INGEST_EVENTS"]),
        created_by=current_user.id,
        is_revoked=False,
        expires_at=exp,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    data = rec.to_dict()
    data["apiKey"] = raw_secret
    return data


@router.delete("/api-keys/{key_id}")
def revoke_api_key(
    key_id: str,
    current_user: UserModel = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    from backend.database.models import ApiKeyModel
    from backend.api.deps import ROLE_PERMISSIONS
    if current_user.role != "SUPER_ADMIN" and "MANAGE_SETTINGS" not in ROLE_PERMISSIONS.get(current_user.role, []):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="MANAGE_SETTINGS permission required")
    rec = db.query(ApiKeyModel).filter(ApiKeyModel.id == key_id, ApiKeyModel.org_id == current_user.org_id).first()
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found")
    rec.is_revoked = True
    db.commit()
    return {"revoked": True, "id": key_id}
