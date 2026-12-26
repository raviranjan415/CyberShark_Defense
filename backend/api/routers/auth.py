import datetime
import uuid
import json
import hashlib
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, status, Request, Header
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import func
from backend.engine.audit_logger import log_audit_event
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
from backend.config import settings
from backend.api.deps import (
    effective_permissions,
    verify_password,
    hash_password,
    create_access_token,
    create_refresh_token,
    get_current_user,
    check_login_rate_limit,
    record_failed_login,
    record_successful_login,
    revoke_token,
    is_token_revoked,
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
    recoveryCode: Optional[str] = None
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


class RefreshTokenRequest(BaseModel):
    refreshToken: Optional[str] = None


class LogoutRequest(BaseModel):
    refreshToken: Optional[str] = None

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
            (func.lower(UserModel.id) == id_lower) |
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
                from backend.engine.audit_logger import log_audit_event
                db.add(LoginAttemptModel(
                    ip_address=client_ip,
                    identifier=id_clean,
                    status="FAILED",
                    failure_reason="USER_NOT_FOUND",
                ))
                db.commit()
                log_audit_event(
                    db,
                    actor=id_clean[:64] or "UNKNOWN",
                    actor_role="UNKNOWN",
                    action="USER_LOGIN_FAILED",
                    entity_type="USER_SESSION",
                    entity_id="UNKNOWN",
                    status="FAILED",
                    org_id="ORG-CYBERSHARK",
                    metadata={"ip": client_ip, "reason": "USER_NOT_FOUND"},
                )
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
                try:
                    from backend.engine.audit_logger import log_audit_event
                    log_audit_event(
                        db,
                        actor=user.name or user.email,
                        actor_role=user.role,
                        action="USER_LOGIN_FAILED",
                        entity_type="USER_SESSION",
                        entity_id=user.id,
                        status="FAILED",
                        org_id=user.org_id,
                        metadata={"ip": client_ip, "reason": "ACCOUNT_LOCKED", "retryAfterSeconds": remaining},
                    )
                except Exception:
                    pass
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Account locked due to consecutive failed attempts. Try again in {remaining} seconds.",
                )

        # 4. Check account active status
        if user.status != "ACTIVE":
            try:
                from backend.engine.audit_logger import log_audit_event
                log_audit_event(
                    db,
                    actor=user.name or user.email,
                    actor_role=user.role,
                    action="USER_LOGIN_FAILED",
                    entity_type="USER_SESSION",
                    entity_id=user.id,
                    status="FAILED",
                    org_id=user.org_id,
                    metadata={"ip": client_ip, "reason": f"ACCOUNT_{user.status}"},
                )
            except Exception:
                pass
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
                from backend.engine.audit_logger import log_audit_event
                db.add(LoginAttemptModel(
                    ip_address=client_ip,
                    identifier=user.id,
                    status="FAILED",
                    failure_reason="INVALID_PASSWORD",
                ))
                db.commit()
                log_audit_event(
                    db,
                    actor=user.name or user.email,
                    actor_role=user.role,
                    action="USER_LOGIN_FAILED",
                    entity_type="USER_SESSION",
                    entity_id=user.id,
                    status="FAILED",
                    org_id=user.org_id,
                    metadata={"ip": client_ip, "reason": "INVALID_PASSWORD"},
                )
            except Exception:
                db.rollback()
            record_failed_login(client_ip)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
            )

        # 5B. Enforce RFC 6238 TOTP MFA (or single-use MFA recovery code) if enabled
        if user.mfa_enabled and user.mfa_secret:
            used_recovery = False
            totp_ok = bool(creds.mfaCode and _verify_totp(user.mfa_secret, creds.mfaCode))
            if not totp_ok:
                rec_candidate = creds.recoveryCode or (
                    creds.mfaCode if (creds.mfaCode and "-" in creds.mfaCode) else None
                )
                if rec_candidate and _consume_recovery_code(db, user, rec_candidate):
                    used_recovery = True
                    try:
                        from backend.engine.audit_logger import log_audit_event
                        log_audit_event(
                            db,
                            actor=user.name or user.email,
                            actor_role=user.role,
                            action="MFA_RECOVERY_CODE_USED",
                            entity_type="USER",
                            entity_id=user.id,
                            status="SUCCESS",
                            org_id=user.org_id,
                            metadata={"ip": client_ip},
                        )
                    except Exception:
                        pass
            if not totp_ok and not used_recovery:
                record_failed_login(client_ip)
                try:
                    from backend.engine.audit_logger import log_audit_event
                    log_audit_event(
                        db,
                        actor=user.name or user.email,
                        actor_role=user.role,
                        action="USER_LOGIN_FAILED",
                        entity_type="USER_SESSION",
                        entity_id=user.id,
                        status="FAILED",
                        org_id=user.org_id,
                        metadata={"ip": client_ip, "reason": "INVALID_MFA_CODE"},
                    )
                except Exception:
                    pass
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Valid MFA authenticator code or recovery code required",
                )

        # 6. Reset failed attempts on success
        record_successful_login(client_ip)
        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login = now

        # 7. Generate session, access token (30m), and rotated refresh token (7d)
        session_id = f"SES-{uuid.uuid4().hex[:12].upper()}"
        token_claims = {
            "sub": user.id,
            "email": user.email,
            "role": user.role,
            "org_id": user.org_id,
            "sid": session_id,
        }
        token = create_access_token(token_claims)
        refresh_token = create_refresh_token(token_claims)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        refresh_hash = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
        access_expires_dt = now + datetime.timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
        refresh_expires_dt = now + datetime.timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

        db_session = SessionModel(
            id=session_id,
            user_id=user.id,
            org_id=user.org_id,
            token_hash=token_hash,
            refresh_token_hash=refresh_hash,
            ip_address=client_ip,
            user_agent=request.headers.get("user-agent", "SOC Console")[:250],
            is_revoked=False,
            expires_at=refresh_expires_dt,
            refresh_expires_at=refresh_expires_dt,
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
                if device.is_revoked:
                    raise HTTPException(403, "Device trust revoked. Sign in without Remember Device.")
                device.last_used = now
                device.last_used_at = now
                device.is_revoked = False

        # 9. Audit Event Registration (Hash-chained per tenant)
        db.add(LoginAttemptModel(
            ip_address=client_ip,
            identifier=user.id,
            status="SUCCESS",
            failure_reason=None,
        ))
        db.commit()
        from backend.engine.audit_logger import log_audit_event
        log_audit_event(
            db,
            actor=user.name or user.email,
            actor_role=user.role,
            action="USER_LOGIN",
            entity_type="USER_SESSION",
            entity_id=session_id,
            status="SUCCESS",
            org_id=user.org_id,
            metadata={"ip": client_ip, "status": "SUCCESS"},
        )

        return {
            "user": user.to_dict(),
            "token": token,
            "accessToken": token,
            "refreshToken": refresh_token,
            "sessionId": session_id,
            "expiresAt": access_expires_dt.isoformat(),
            "refreshExpiresAt": refresh_expires_dt.isoformat(),
        }
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not complete sign-in",
        )

@router.post("/register")
def register(data: RegisterRequest, db: Session = Depends(get_db)):
    if not settings.is_demo:
        raise HTTPException(403, "Registration is managed by your organization administrator.")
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

    now = datetime.datetime.now(datetime.timezone.utc)
    session_id = f"SES-{uuid.uuid4().hex[:12].upper()}"
    token_claims = {"sub": user.id, "email": user.email, "role": user.role, "org_id": user.org_id, "sid": session_id}
    token = create_access_token(token_claims)
    refresh_token = create_refresh_token(token_claims)
    access_exp = now + datetime.timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    refresh_exp = now + datetime.timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    db.add(SessionModel(
        id=session_id,
        user_id=user.id,
        org_id=user.org_id,
        token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
        refresh_token_hash=hashlib.sha256(refresh_token.encode("utf-8")).hexdigest(),
        ip_address="127.0.0.1",
        user_agent="SOC Registration",
        is_revoked=False,
        expires_at=refresh_exp,
        refresh_expires_at=refresh_exp,
        last_active=now,
    ))
    db.commit()
    return {
        "user": user.to_dict(),
        "token": token,
        "accessToken": token,
        "refreshToken": refresh_token,
        "sessionId": session_id,
        "expiresAt": access_exp.isoformat(),
        "refreshExpiresAt": refresh_exp.isoformat(),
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

    db.query(PasswordResetRequestModel).filter_by(user_id=current_user.id).delete()
    log_audit_event(db,current_user.id,current_user.role,"USER_PASSWORD_CHANGE","USER",current_user.id,org_id=current_user.org_id)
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
        "message": "Contact your organization administrator to verify your identity and reset your password. This installation does not send reset email.",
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

    log_audit_event(db,user.id,user.role,"USER_PASSWORD_RESET","USER",user.id,org_id=user.org_id)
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
    if sess.user_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot revoke another user's session")
    sess.is_revoked = True
    db.commit()
    try:
        from backend.engine.audit_logger import log_audit_event
        log_audit_event(
            db,
            actor=current_user.name or current_user.email,
            actor_role=current_user.role,
            action="USER_SESSION_REVOKED",
            entity_type="USER_SESSION",
            entity_id=session_id,
            status="SUCCESS",
            org_id=current_user.org_id,
            metadata={"reason": "Self-service session revocation"},
        )
    except Exception:
        pass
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
    if dev.user_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot revoke another user's device")
    dev.is_revoked = True
    db.commit()
    try:
        from backend.engine.audit_logger import log_audit_event
        log_audit_event(
            db,
            actor=current_user.name or current_user.email,
            actor_role=current_user.role,
            action="USER_TRUSTED_DEVICE_REVOKED",
            entity_type="TRUSTED_DEVICE",
            entity_id=device_id,
            status="SUCCESS",
            org_id=current_user.org_id,
            metadata={"reason": "Self-service trusted device revocation"},
        )
    except Exception:
        pass
    return {"success": True, "message": "Trusted device revoked."}

@router.post("/refresh")
def refresh_session_tokens(
    request: Request,
    req: Optional[RefreshTokenRequest] = None,
    authorization: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    """Rotate refresh token and issue a fresh 30-minute access token without forcing re-login."""
    import jwt

    raw_refresh = req.refreshToken.strip() if req and req.refreshToken else None
    if not raw_refresh and authorization and authorization.startswith("Bearer "):
        raw_refresh = authorization.replace("Bearer ", "").strip()
    if not raw_refresh:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token is required")

    if is_token_revoked(raw_refresh):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token has been revoked")

    try:
        payload = jwt.decode(raw_refresh, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token has expired")
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

    if payload.get("token_type") != "refresh":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token is not a refresh token")

    user_id = payload.get("sub")
    sid = payload.get("sid")
    if not user_id or not sid:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed refresh token")

    user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not user or user.status != "ACTIVE":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account unavailable")

    token_iat = payload.get("iat")
    if user.password_changed_at and token_iat and token_iat < (user.password_changed_at.replace(tzinfo=datetime.timezone.utc).timestamp() - 2):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session invalidated by password change")

    old_hash = hashlib.sha256(raw_refresh.encode("utf-8")).hexdigest()
    sess = db.query(SessionModel).filter(
        SessionModel.id == sid,
        SessionModel.user_id == user.id,
        SessionModel.is_revoked == False,
    ).first()
    if not sess or sess.refresh_token_hash != old_hash or sess.org_id != user.org_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or rotated; please log in again")

    now = datetime.datetime.now(datetime.timezone.utc)
    if sess.refresh_expires_at:
        r_exp = sess.refresh_expires_at if sess.refresh_expires_at.tzinfo else sess.refresh_expires_at.replace(tzinfo=datetime.timezone.utc)
        if r_exp <= now:
            sess.is_revoked = True
            db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh session expired")

    # Blacklist previous refresh token & issue rotated pair
    claims = {
        "sub": user.id,
        "email": user.email,
        "role": user.role,
        "org_id": user.org_id,
        "sid": sess.id,
    }
    new_access = create_access_token(claims)
    new_refresh = create_refresh_token(claims)
    access_exp = now + datetime.timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    refresh_exp = now + datetime.timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    rotated = db.query(SessionModel).filter_by(id=sid, user_id=user.id, is_revoked=False,
        refresh_token_hash=old_hash).update({
            "token_hash": hashlib.sha256(new_access.encode()).hexdigest(),
            "refresh_token_hash": hashlib.sha256(new_refresh.encode()).hexdigest(),
            "last_active": now, "expires_at": refresh_exp, "refresh_expires_at": refresh_exp,
        }, synchronize_session=False)
    if rotated != 1:
        db.rollback()
        raise HTTPException(401, "Refresh token already used or revoked")
    db.commit()

    return {
        "user": user.to_dict(),
        "token": new_access,
        "accessToken": new_access,
        "refreshToken": new_refresh,
        "sessionId": sess.id,
        "expiresAt": access_exp.isoformat(),
        "refreshExpiresAt": refresh_exp.isoformat(),
    }


@router.get("/me")
def get_me(current_user: UserModel = Depends(get_current_user)):
    return current_user.to_dict()

@router.post("/logout")
def logout(
    req: Optional[LogoutRequest] = None,
    authorization: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    sess_org = "ORG-CYBERSHARK"
    sess_actor = "SYSTEM"
    sess_role = "ANALYST"
    sess_id = "UNKNOWN"
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ")[1]
        revoke_token(token)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        sess = db.query(SessionModel).filter(SessionModel.token_hash == token_hash).first()
        if sess:
            sess.is_revoked = True
            sess_org = sess.org_id or sess_org
            sess_id = sess.id
            usr = db.query(UserModel).filter(UserModel.id == sess.user_id).first()
            if usr:
                sess_actor = usr.name or usr.email
                sess_role = usr.role
        db.query(SessionModel).filter(SessionModel.token_hash == token_hash).update({"is_revoked": True})
    if req and req.refreshToken:
        revoke_token(req.refreshToken.strip())
        r_hash = hashlib.sha256(req.refreshToken.strip().encode("utf-8")).hexdigest()
        db.query(SessionModel).filter(SessionModel.refresh_token_hash == r_hash).update({"is_revoked": True})
    db.commit()
    try:
        from backend.engine.audit_logger import log_audit_event
        log_audit_event(
            db,
            actor=sess_actor,
            actor_role=sess_role,
            action="USER_LOGOUT",
            entity_type="USER_SESSION",
            entity_id=sess_id,
            status="SUCCESS",
            org_id=sess_org,
        )
    except Exception:
        pass
    return {"success": True, "message": "Session invalidated and token revoked successfully."}

@router.post("/bootstrap-admin")
def bootstrap_admin(req: BootstrapAdminRequest, db: Session = Depends(get_db)):
    """One-time bootstrap endpoint to initialize first Super Administrator."""
    import os, secrets
    expected = os.getenv("CYBERSHARK_BOOTSTRAP_TOKEN", "")
    if not expected or not secrets.compare_digest(expected.encode(), req.bootstrapToken.encode()):
        raise HTTPException(403, "Bootstrap unavailable")
    if len(req.password) < 12:
        raise HTTPException(400, "Use at least 12 characters")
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
    try:
        from backend.engine.audit_logger import log_audit_event
        log_audit_event(
            db,
            actor=admin_user.name or admin_user.email,
            actor_role="SUPER_ADMIN",
            action="SUPER_ADMIN_BOOTSTRAPPED",
            entity_type="USER",
            entity_id=admin_user.id,
            status="SUCCESS",
            org_id=admin_user.org_id,
            metadata={"email": admin_user.email, "reason": "Initial administrator bootstrap"},
        )
    except Exception:
        pass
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


def _generate_recovery_codes(count: int = 8) -> tuple[List[str], List[str]]:
    import secrets
    plain_codes: List[str] = []
    hashed_codes: List[str] = []
    for _ in range(count):
        raw = secrets.token_hex(4).upper()
        code = f"{raw[:4]}-{raw[4:]}"
        plain_codes.append(code)
        hashed_codes.append(hashlib.sha256(code.encode("utf-8")).hexdigest())
    return plain_codes, hashed_codes


def _consume_recovery_code(db: Session, user: UserModel, code: str) -> bool:
    norm = (code or "").strip().upper()
    if not norm:
        return False
    cand_hash = hashlib.sha256(norm.encode("utf-8")).hexdigest()
    try:
        stored = json.loads(getattr(user, "mfa_recovery_codes_json", "[]") or "[]")
    except Exception:
        stored = []
    if cand_hash not in stored:
        return False
    stored = [h for h in stored if h != cand_hash]
    user.mfa_recovery_codes_json = json.dumps(stored)
    db.commit()
    return True


class MFACodeRequest(BaseModel):
    code: str

@router.post("/mfa/setup")
def setup_mfa(current_user: UserModel = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.mfa_enabled:
        raise HTTPException(409, "Verify and disable the current authenticator before replacing it")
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
    plain_codes, hashed_codes = _generate_recovery_codes(8)
    current_user.mfa_enabled = True
    current_user.mfa_recovery_codes_json = json.dumps(hashed_codes)
    log_audit_event(db,current_user.id,current_user.role,"MFA_ENABLED","USER",current_user.id,org_id=current_user.org_id)
    return {"mfaEnabled": True, "recoveryCodes": plain_codes}


@router.post("/mfa/recovery-codes/regenerate")
def regenerate_mfa_recovery_codes(
    req: MFACodeRequest,
    current_user: UserModel = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not current_user.mfa_enabled or not current_user.mfa_secret or not _verify_totp(current_user.mfa_secret, req.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Valid TOTP code required to regenerate recovery codes")
    plain_codes, hashed_codes = _generate_recovery_codes(8)
    current_user.mfa_recovery_codes_json = json.dumps(hashed_codes)
    log_audit_event(
        db,
        current_user.id,
        current_user.role,
        "MFA_RECOVERY_CODES_REGENERATED",
        "USER",
        current_user.id,
        org_id=current_user.org_id,
    )
    return {"recoveryCodes": plain_codes}


@router.post("/mfa/disable")
def disable_mfa(req: MFACodeRequest, current_user: UserModel = Depends(get_current_user), db: Session = Depends(get_db)):
    if not current_user.mfa_secret or not _verify_totp(current_user.mfa_secret, req.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP verification code")
    current_user.mfa_enabled = False
    current_user.mfa_secret = None
    current_user.mfa_recovery_codes_json = "[]"
    log_audit_event(db,current_user.id,current_user.role,"MFA_DISABLED","USER",current_user.id,org_id=current_user.org_id)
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
    if "MANAGE_SETTINGS" not in effective_permissions(current_user):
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
    if "MANAGE_SETTINGS" not in effective_permissions(current_user):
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
    if "MANAGE_SETTINGS" not in effective_permissions(current_user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="MANAGE_SETTINGS permission required")
    rec = db.query(ApiKeyModel).filter(ApiKeyModel.id == key_id, ApiKeyModel.org_id == current_user.org_id).first()
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found")
    rec.is_revoked = True
    db.commit()
    return {"revoked": True, "id": key_id}
