"""
CyberShark Defense — Internal SOC Chat & Secure Artifact Sharing Channel.
Enables analysts within the same tenant organization to collaborate via Direct
Messages, Team Channels, and Investigation War-Rooms, sharing verified AI Inventory
Reports, Incidents, Evidence, Asset Inventories, and CSQL Queries internally.
"""

import datetime
import hashlib
import json
import re
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.api.deps import (
    canonical_role,
    effective_permissions,
    get_current_tenant_id,
    get_current_user,
    verify_tenant_access,
)
from backend.database.models import (
    AssetModel,
    ChatChannelMemberModel,
    ChatChannelModel,
    ChatMessageModel,
    ChatPresenceModel,
    EvidenceModel,
    IncidentModel,
    InvestigationInventoryReportModel,
    InvestigationModel,
    NotificationModel,
    NotificationPreferenceModel,
    UserModel,
)
from backend.database.session import get_db
from backend.engine.audit_logger import log_audit_event
from backend.infrastructure.redis import redis_service
from backend.inventory.base import sanitize_engine_brand

router = APIRouter(prefix="/collaboration", tags=["SOC Collaboration & Internal Sharing"])

ALLOWED_CHANNEL_TYPES = {"DIRECT", "TEAM", "INVESTIGATION", "DEPARTMENT", "ANNOUNCEMENT"}
ALLOWED_ARTIFACT_TYPES = {
    "INVESTIGATION_REPORT",
    "INCIDENT",
    "EVIDENCE",
    "ASSET_INVENTORY",
    "CSQL_QUERY",
}
SAFE_CHAT_EXTENSIONS = {
    ".txt", ".log", ".json", ".jsonl", ".csv", ".cef", ".leef",
    ".md", ".pdf", ".png", ".jpg", ".jpeg", ".evtx", ".pcap", ".zip",
}
BLOCKED_CHAT_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".dll", ".scr", ".msi", ".sh",
}
MAX_CHAT_ATTACHMENT_BYTES = 10 * 1024 * 1024
CHAT_ATTACHMENT_DIR = Path("data/chat_attachments")
ARTIFACT_VIEW_PERMISSIONS: Dict[str, set[str]] = {
    "INCIDENT": {"VIEW_ALERTS", "INVESTIGATE_INCIDENTS"},
    "EVIDENCE": {"VIEW_PROVENANCE", "INVESTIGATE_INCIDENTS"},
    "INVESTIGATION_REPORT": {"GENERATE_REPORTS", "INVESTIGATE_INCIDENTS"},
    "ASSET_INVENTORY": {"VIEW_ALERTS", "INVESTIGATE_INCIDENTS"},
    "CSQL_QUERY": {"SEARCH", "VIEW_ALERTS"},
}
ANNOUNCEMENT_POSTER_ROLES = {
    "SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ADMINISTRATOR", "SOC_MANAGER", "L3_ANALYST"
}


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _as_utc(dt: Optional[datetime.datetime]) -> Optional[datetime.datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


async def _push_realtime_chat_event(org_id: str, event_payload: Dict[str, Any]) -> None:
    try:
        from backend.main import ws_manager

        if ws_manager.active_connections:
            await ws_manager.broadcast(
                {
                    "type": "collaboration_message",
                    "timestamp": _utc_now().isoformat(),
                    "payload": event_payload,
                },
                target_org_id=org_id,
            )
    except Exception:
        pass
    try:
        client = redis_service.get_client()
        if client:
            client.publish(f"cybershark:collab:{org_id}", json.dumps(event_payload, default=str))
    except Exception:
        pass


class CreateChannelRequest(BaseModel):
    name: Optional[str] = None
    channel_type: Optional[str] = None
    channelType: Optional[str] = None
    recipient_user_id: Optional[str] = None
    recipientUserId: Optional[str] = None
    member_user_ids: Optional[List[str]] = Field(default=None)
    memberUserIds: Optional[List[str]] = Field(default=None)
    investigation_id: Optional[str] = None
    investigationId: Optional[str] = None
    incident_id: Optional[str] = None
    incidentId: Optional[str] = None
    department: Optional[str] = None
    announcement_only: Optional[bool] = None
    announcementOnly: Optional[bool] = None
    is_private: Optional[bool] = None
    isPrivate: Optional[bool] = None


class SendMessageRequest(BaseModel):
    body: str = ""
    message_type: Optional[str] = None
    messageType: Optional[str] = None
    shared_artifact_type: Optional[str] = None
    sharedArtifactType: Optional[str] = None
    shared_artifact_id: Optional[str] = None
    sharedArtifactId: Optional[str] = None
    shared_artifact_payload: Optional[Dict[str, Any]] = None
    sharedArtifactPayload: Optional[Dict[str, Any]] = None
    reply_to_message_id: Optional[str] = None
    replyToMessageId: Optional[str] = None
    mentions: Optional[List[str]] = None
    client_message_id: Optional[str] = None
    clientMessageId: Optional[str] = None


class PresenceUpdateRequest(BaseModel):
    status: str = "ONLINE"


class NotificationPreferenceUpdateRequest(BaseModel):
    chatMentions: Optional[bool] = None
    directMessages: Optional[bool] = None
    warRoomAlerts: Optional[bool] = None
    emailDigest: Optional[bool] = None


class ShareArtifactRequest(BaseModel):
    artifact_type: Optional[str] = None
    artifactType: Optional[str] = None
    artifact_id: Optional[str] = None
    artifactId: Optional[str] = None
    recipient_user_ids: Optional[List[str]] = None
    recipientUserIds: Optional[List[str]] = None
    channel_ids: Optional[List[str]] = None
    channelIds: Optional[List[str]] = None
    note: Optional[str] = ""
    payload: Optional[Dict[str, Any]] = None


def _get_org_users_map(db: Session, tenant_id: str, user_ids: List[str]) -> Dict[str, UserModel]:
    if not user_ids:
        return {}
    rows = db.query(UserModel).filter(UserModel.id.in_(list(set(user_ids)))).all()
    by_id = {u.id: u for u in rows}
    for uid in set(user_ids):
        u = by_id.get(uid)
        if not u:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Target collaborator '{uid}' not found.",
            )
        verify_tenant_access(u.org_id, tenant_id)
    return by_id


def _ensure_channel_access(
    db: Session,
    channel_id: str,
    current_user: UserModel,
    tenant_id: str,
    enroll_public: bool = False,
) -> tuple[ChatChannelModel, Optional[ChatChannelMemberModel]]:
    ch = db.query(ChatChannelModel).filter(ChatChannelModel.id == channel_id).first()
    if not ch:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chat channel not found")
    verify_tenant_access(ch.org_id, tenant_id)

    member = (
        db.query(ChatChannelMemberModel)
        .filter(
            ChatChannelMemberModel.channel_id == ch.id,
            ChatChannelMemberModel.user_id == current_user.id,
        )
        .first()
    )
    if ch.channel_type == "DIRECT":
        if not member:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: You are not a member of this private SOC channel.",
            )
    elif ch.is_private:
        same_dept_private = (
            ch.channel_type == "DEPARTMENT"
            and ch.department
            and (current_user.department or "").strip().lower() == ch.department.strip().lower()
        )
        if not member and not same_dept_private:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: You are not a member of this private SOC channel.",
            )
    elif enroll_public and not member:
        member = ChatChannelMemberModel(
            id=f"CHM-{uuid.uuid4().hex[:8].upper()}",
            channel_id=ch.id,
            org_id=tenant_id,
            user_id=current_user.id,
            role_in_channel="MEMBER",
            last_read_at=None,
        )
        db.add(member)
        db.commit()
        db.refresh(member)

    return ch, member


def _caller_can_access_artifact_type(current_user: UserModel, artifact_type: Optional[str]) -> bool:
    if not artifact_type:
        return True
    req_perms = ARTIFACT_VIEW_PERMISSIONS.get(artifact_type.strip().upper())
    if not req_perms:
        return True
    return bool(effective_permissions(current_user).intersection(req_perms))


def _redact_message_for_user(msg_dict: Dict[str, Any], current_user: UserModel) -> Dict[str, Any]:
    a_type = msg_dict.get("sharedArtifactType")
    if a_type and not _caller_can_access_artifact_type(current_user, a_type):
        out = dict(msg_dict)
        out["sharedArtifactId"] = None
        out["sharedArtifactPayload"] = {
            "restricted": True,
            "reason": f"Insufficient privilege to view {a_type} artifact details.",
        }
        return out
    return msg_dict


def _extract_mentions(
    db: Session,
    tenant_id: str,
    body: str,
    explicit_mentions: Optional[List[str]] = None,
) -> List[str]:
    org_users = (
        db.query(UserModel)
        .filter(UserModel.org_id == tenant_id, UserModel.status == "ACTIVE")
        .all()
    )
    by_token: Dict[str, str] = {}
    for u in org_users:
        by_token[u.id.lower()] = u.id
        if u.email:
            by_token[u.email.lower()] = u.id
            by_token[u.email.split("@", 1)[0].lower()] = u.id
        if u.name:
            by_token[re.sub(r"\s+", "", u.name).lower()] = u.id
            by_token[re.sub(r"\s+", ".", u.name).lower()] = u.id

    found: List[str] = []
    for raw in (explicit_mentions or []):
        key = str(raw or "").strip().lstrip("@").lower()
        uid = by_token.get(key)
        if uid and uid not in found:
            found.append(uid)
    for match in re.findall(r"@([A-Za-z0-9_.@-]+)", body or ""):
        uid = by_token.get(match.strip().lower())
        if uid and uid not in found:
            found.append(uid)
    return found


def _dispatch_chat_notifications(
    db: Session,
    tenant_id: str,
    sender: UserModel,
    ch: ChatChannelModel,
    msg: ChatMessageModel,
    mentioned_ids: List[str],
) -> None:
    targets: Dict[str, str] = {}
    for uid in mentioned_ids:
        if uid != sender.id:
            targets[uid] = "CHAT_MENTION"
    if ch.channel_type == "DIRECT":
        members = (
            db.query(ChatChannelMemberModel)
            .filter(ChatChannelMemberModel.channel_id == ch.id, ChatChannelMemberModel.org_id == tenant_id)
            .all()
        )
        for m in members:
            if m.user_id != sender.id and m.user_id not in targets:
                targets[m.user_id] = "DIRECT_MESSAGE"
    if not targets:
        return

    pref_rows = (
        db.query(NotificationPreferenceModel)
        .filter(NotificationPreferenceModel.org_id == tenant_id, NotificationPreferenceModel.user_id.in_(list(targets.keys())))
        .all()
    )
    prefs = {p.user_id: p for p in pref_rows}
    users = {
        u.id: u
        for u in db.query(UserModel).filter(UserModel.org_id == tenant_id, UserModel.id.in_(list(targets.keys()))).all()
    }
    now = _utc_now()
    for uid, ev_type in targets.items():
        p = prefs.get(uid)
        if p is not None:
            if ev_type == "CHAT_MENTION" and not bool(p.chat_mentions):
                continue
            if ev_type == "DIRECT_MESSAGE" and not bool(p.direct_messages):
                continue
        u = users.get(uid)
        db.add(
            NotificationModel(
                id=f"NOTIF-{uuid.uuid4().hex[:8].upper()}",
                org_id=tenant_id,
                recipient_id=uid,
                recipient_role=u.role if u else "L1_ANALYST",
                event_type=ev_type,
                entity_type="CHAT_CHANNEL",
                entity_id=ch.id,
                priority="HIGH" if ev_type == "CHAT_MENTION" else "MEDIUM",
                message=sanitize_engine_brand(
                    f"{sender.name or sender.email} mentioned you in {ch.name}: {(msg.body or '')[:120]}"
                    if ev_type == "CHAT_MENTION"
                    else f"Direct message from {sender.name or sender.email}: {(msg.body or '')[:120]}"
                ),
                deep_link=f"/soc-chat?channel={ch.id}",
                read_status="UNREAD",
                delivery_status="DELIVERED",
                delivered_at=now,
            )
        )
    db.commit()


def _enrich_channel(
    db: Session,
    ch: ChatChannelModel,
    current_user_id: str,
) -> Dict[str, Any]:
    members_rows = (
        db.query(ChatChannelMemberModel)
        .filter(ChatChannelMemberModel.channel_id == ch.id)
        .all()
    )
    member_user_ids = [m.user_id for m in members_rows]
    user_rows = (
        db.query(UserModel).filter(UserModel.id.in_(member_user_ids)).all()
        if member_user_ids
        else []
    )
    users_by_id = {u.id: u for u in user_rows}

    my_member = next((m for m in members_rows if m.user_id == current_user_id), None)
    my_read_at = _as_utc(my_member.last_read_at) if my_member else None

    ch_msgs = (
        db.query(ChatMessageModel)
        .filter(ChatMessageModel.channel_id == ch.id)
        .order_by(ChatMessageModel.created_at.desc())
        .all()
    )
    unread_count = 0
    for m in ch_msgs:
        if m.sender_id == current_user_id:
            continue
        m_created = _as_utc(m.created_at)
        if my_read_at is None or (m_created and m_created > my_read_at):
            unread_count += 1

    enriched = ch.to_dict()
    enriched["members"] = [
        {
            "userId": m.user_id,
            "roleInChannel": m.role_in_channel,
            "name": users_by_id[m.user_id].name if m.user_id in users_by_id else m.user_id,
            "email": users_by_id[m.user_id].email if m.user_id in users_by_id else None,
            "role": users_by_id[m.user_id].role if m.user_id in users_by_id else None,
        }
        for m in members_rows
    ]
    enriched["unreadCount"] = unread_count
    enriched["lastMessage"] = ch_msgs[0].to_dict() if ch_msgs else None
    return enriched


def _open_or_create_direct_channel(
    db: Session,
    tenant_id: str,
    current_user: UserModel,
    recipient: UserModel,
    custom_name: Optional[str] = None,
) -> ChatChannelModel:
    target_set = {current_user.id, recipient.id}
    existing_dms = (
        db.query(ChatChannelModel)
        .filter(
            ChatChannelModel.org_id == tenant_id,
            ChatChannelModel.channel_type == "DIRECT",
        )
        .all()
    )
    for dm in existing_dms:
        m_ids = {
            row.user_id
            for row in db.query(ChatChannelMemberModel)
            .filter(ChatChannelMemberModel.channel_id == dm.id)
            .all()
        }
        if m_ids == target_set:
            return dm

    ch_id = f"CH-{uuid.uuid4().hex[:8].upper()}"
    dm_name = custom_name or f"DM: {current_user.name} & {recipient.name}"
    ch = ChatChannelModel(
        id=ch_id,
        org_id=tenant_id,
        name=sanitize_engine_brand(dm_name)[:120],
        channel_type="DIRECT",
        created_by=current_user.id,
        is_private=True,
    )
    db.add(ch)
    db.add(
        ChatChannelMemberModel(
            id=f"CHM-{uuid.uuid4().hex[:8].upper()}",
            channel_id=ch_id,
            org_id=tenant_id,
            user_id=current_user.id,
            role_in_channel="OWNER",
            last_read_at=_utc_now(),
        )
    )
    if recipient.id != current_user.id:
        db.add(
            ChatChannelMemberModel(
                id=f"CHM-{uuid.uuid4().hex[:8].upper()}",
                channel_id=ch_id,
                org_id=tenant_id,
                user_id=recipient.id,
                role_in_channel="MEMBER",
                last_read_at=None,
            )
        )
    db.commit()
    db.refresh(ch)
    return ch


def _resolve_verified_artifact(
    db: Session,
    tenant_id: str,
    artifact_type: str,
    artifact_id: Optional[str],
    fallback_payload: Optional[Dict[str, Any]] = None,
    current_user: Optional[UserModel] = None,
) -> tuple[str, Optional[str], Dict[str, Any]]:
    a_type = (artifact_type or "").strip().upper()
    if a_type not in ALLOWED_ARTIFACT_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid artifact_type '{artifact_type}'. Must be one of {sorted(ALLOWED_ARTIFACT_TYPES)}.",
        )
    if current_user is not None and not _caller_can_access_artifact_type(current_user, a_type):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Forbidden: Insufficient privileges to access or share {a_type} artifacts.",
        )

    if a_type == "CSQL_QUERY":
        payload = dict(fallback_payload or {})
        payload["artifactType"] = "CSQL_QUERY"
        if artifact_id and "query" not in payload:
            payload["query"] = artifact_id
        return a_type, artifact_id, payload

    if not artifact_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"artifact_id is required when sharing '{a_type}'.",
        )

    if a_type == "INVESTIGATION_REPORT":
        rep = db.query(InvestigationInventoryReportModel).filter(InvestigationInventoryReportModel.id == artifact_id).first()
        if not rep:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation report not found")
        verify_tenant_access(rep.org_id, tenant_id)
        return a_type, rep.id, {
            "reportId": rep.id,
            "investigationId": rep.investigation_id,
            "incidentId": rep.incident_id,
            "title": sanitize_engine_brand(rep.title),
            "status": rep.status,
            "requiredLevel": rep.required_level,
            "allowedBy": rep.allowed_by,
            "allowedByRole": rep.allowed_by_role,
            "aiProviderUsed": rep.ai_provider_used,
            "reportSha256": rep.report_sha256,
        }

    if a_type == "INCIDENT":
        inc = db.query(IncidentModel).filter(IncidentModel.id == artifact_id).first()
        if not inc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
        verify_tenant_access(inc.org_id, tenant_id)
        return a_type, inc.id, {
            "incidentId": inc.id,
            "title": sanitize_engine_brand(inc.title),
            "severity": inc.severity,
            "status": inc.status,
            "assignedAnalyst": inc.assigned_analyst,
        }

    if a_type == "EVIDENCE":
        ev = db.query(EvidenceModel).filter(EvidenceModel.id == artifact_id).first()
        if not ev:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found")
        verify_tenant_access(ev.org_id, tenant_id)
        return a_type, ev.id, {
            "evidenceId": ev.id,
            "sourceType": ev.source_type,
            "summary": sanitize_engine_brand(ev.summary),
            "trustScore": ev.trust_score,
            "contentHashSha256": ev.content_hash_sha256,
        }

    ast = db.query(AssetModel).filter(AssetModel.id == artifact_id).first()
    if not ast:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    verify_tenant_access(ast.org_id, tenant_id)
    return a_type, ast.id, {
        "assetId": ast.id,
        "hostname": ast.hostname,
        "ip": ast.ip,
        "os": sanitize_engine_brand(ast.os),
        "riskScore": ast.risk_score,
        "status": ast.status,
    }


@router.get("/users")
def list_org_collaborators(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rows = (
        db.query(UserModel)
        .filter(UserModel.org_id == tenant_id, UserModel.status == "ACTIVE")
        .order_by(UserModel.name.asc())
        .all()
    )
    presence_rows = (
        db.query(ChatPresenceModel)
        .filter(ChatPresenceModel.org_id == tenant_id)
        .all()
    )
    presence_map = {p.user_id: p.status for p in presence_rows}
    return [
        {
            "id": u.id,
            "orgId": u.org_id,
            "name": u.name,
            "email": u.email,
            "role": u.role,
            "department": u.department,
            "status": u.status,
            "presenceStatus": presence_map.get(u.id, "ONLINE" if u.id == current_user.id else "OFFLINE"),
        }
        for u in rows
    ]


@router.get("/channels")
def list_channels(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    member_ch_ids = {
        m.channel_id
        for m in db.query(ChatChannelMemberModel)
        .filter(ChatChannelMemberModel.org_id == tenant_id, ChatChannelMemberModel.user_id == current_user.id)
        .all()
    }
    org_channels = (
        db.query(ChatChannelModel)
        .filter(ChatChannelModel.org_id == tenant_id)
        .all()
    )
    visible: List[ChatChannelModel] = []
    for ch in org_channels:
        if ch.id in member_ch_ids:
            visible.append(ch)
        elif ch.channel_type == "DEPARTMENT" and ch.is_private and ch.department and (current_user.department or "").strip().lower() == ch.department.strip().lower():
            visible.append(ch)
        elif not ch.is_private and ch.channel_type in ("TEAM", "INVESTIGATION", "DEPARTMENT", "ANNOUNCEMENT"):
            visible.append(ch)

    visible.sort(
        key=lambda c: _as_utc(c.last_message_at or c.created_at) or datetime.datetime.min.replace(tzinfo=datetime.timezone.utc),
        reverse=True,
    )
    enriched = []
    for ch in visible:
        item = _enrich_channel(db, ch, current_user.id)
        if item.get("lastMessage"):
            item["lastMessage"] = _redact_message_for_user(item["lastMessage"], current_user)
        enriched.append(item)
    return enriched


@router.post("/channels")
def create_or_open_channel(
    req: CreateChannelRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ch_type = (req.channel_type or req.channelType or "TEAM").strip().upper()
    if ch_type not in ALLOWED_CHANNEL_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid channel_type '{ch_type}'. Must be one of {sorted(ALLOWED_CHANNEL_TYPES)}.",
        )
    if ch_type == "ANNOUNCEMENT" and canonical_role(current_user.role) not in ANNOUNCEMENT_POSTER_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Creating SOC announcement channels requires L3 Analyst, SOC Manager, or Admin authorization.",
        )
    if canonical_role(current_user.role) == "EMPLOYEE" and ch_type != "DIRECT":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Employee accounts may only participate in direct verification channels.",
        )

    rec_id = req.recipient_user_id or req.recipientUserId
    member_ids = list(req.member_user_ids if req.member_user_ids is not None else (req.memberUserIds or []))
    if rec_id and rec_id not in member_ids:
        member_ids.append(rec_id)

    users_map = _get_org_users_map(db, tenant_id, member_ids)

    inv_id = req.investigation_id or req.investigationId
    inc_id = req.incident_id or req.incidentId
    if inv_id:
        inv = db.query(InvestigationModel).filter(InvestigationModel.id == inv_id).first()
        if inv:
            verify_tenant_access(inv.org_id, tenant_id)
        else:
            inc_fallback = db.query(IncidentModel).filter(IncidentModel.id == inv_id).first()
            if inc_fallback:
                verify_tenant_access(inc_fallback.org_id, tenant_id)
            else:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    if inc_id:
        inc = db.query(IncidentModel).filter(IncidentModel.id == inc_id).first()
        if not inc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
        verify_tenant_access(inc.org_id, tenant_id)

    if ch_type == "DIRECT":
        other_ids = [uid for uid in member_ids if uid != current_user.id]
        recipient = users_map[other_ids[0]] if other_ids else current_user
        ch = _open_or_create_direct_channel(db, tenant_id, current_user, recipient, req.name)
        return _enrich_channel(db, ch, current_user.id)

    ch_id = f"CH-{uuid.uuid4().hex[:8].upper()}"
    is_private = bool(req.is_private if req.is_private is not None else (req.isPrivate or False))
    announcement_only = bool(
        req.announcement_only
        if req.announcement_only is not None
        else (req.announcementOnly if req.announcementOnly is not None else (ch_type == "ANNOUNCEMENT"))
    )
    dept = (req.department or (current_user.department if ch_type == "DEPARTMENT" else None))
    default_name = (
        f"War-Room: {inv_id or inc_id}"
        if ch_type == "INVESTIGATION"
        else f"Dept: {dept or 'SOC'}"
        if ch_type == "DEPARTMENT"
        else "SOC Announcements"
        if ch_type == "ANNOUNCEMENT"
        else f"SOC Team Channel ({ch_id})"
    )
    ch = ChatChannelModel(
        id=ch_id,
        org_id=tenant_id,
        name=sanitize_engine_brand((req.name or default_name).strip())[:120],
        channel_type=ch_type,
        investigation_id=inv_id,
        incident_id=inc_id,
        department=dept[:64] if dept else None,
        announcement_only=announcement_only,
        created_by=current_user.id,
        is_private=is_private,
    )
    db.add(ch)
    db.add(
        ChatChannelMemberModel(
            id=f"CHM-{uuid.uuid4().hex[:8].upper()}",
            channel_id=ch_id,
            org_id=tenant_id,
            user_id=current_user.id,
            role_in_channel="OWNER",
            last_read_at=_utc_now(),
        )
    )
    for uid in member_ids:
        if uid != current_user.id:
            db.add(
                ChatChannelMemberModel(
                    id=f"CHM-{uuid.uuid4().hex[:8].upper()}",
                    channel_id=ch_id,
                    org_id=tenant_id,
                    user_id=uid,
                    role_in_channel="MEMBER",
                    last_read_at=None,
                )
            )
    db.commit()
    db.refresh(ch)
    return _enrich_channel(db, ch, current_user.id)


@router.get("/channels/{channel_id}/messages")
def list_channel_messages(
    channel_id: str,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    since: Optional[str] = Query(None, description="ISO-8601 timestamp or message ID for reconnect recovery"),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ch, _ = _ensure_channel_access(db, channel_id, current_user, tenant_id, enroll_public=False)
    all_rows = (
        db.query(ChatMessageModel)
        .filter(ChatMessageModel.channel_id == ch.id, ChatMessageModel.org_id == tenant_id)
        .order_by(ChatMessageModel.created_at.asc())
        .all()
    )
    if since:
        if since.startswith("MSG-"):
            idx = next((i for i, r in enumerate(all_rows) if r.id == since), None)
            if idx is not None:
                all_rows = all_rows[idx + 1 :]
        else:
            try:
                since_dt = datetime.datetime.fromisoformat(since.replace("Z", "+00:00"))
                if since_dt.tzinfo is None:
                    since_dt = since_dt.replace(tzinfo=datetime.timezone.utc)
            except Exception:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid 'since' timestamp cursor.")
            all_rows = [r for r in all_rows if (_as_utc(r.created_at) or _utc_now()) > since_dt]

    total = len(all_rows)
    rows = all_rows[offset : offset + limit]
    return {
        "channel": _enrich_channel(db, ch, current_user.id),
        "messages": [_redact_message_for_user(r.to_dict(), current_user) for r in rows],
        "total": total,
        "hasMore": (offset + len(rows)) < total,
    }


@router.get("/messages/search")
def search_messages(
    q: str = Query(..., min_length=1, max_length=200),
    channel_id: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    if channel_id:
        _ensure_channel_access(db, channel_id, current_user, tenant_id, enroll_public=False)
        allowed_ch_ids = [channel_id]
    else:
        allowed_ch_ids = [c["id"] for c in list_channels(db=db, current_user=current_user, tenant_id=tenant_id)]

    if not allowed_ch_ids:
        return {"query": q, "results": [], "total": 0}

    needle = q.strip().lower()
    rows = (
        db.query(ChatMessageModel)
        .filter(
            ChatMessageModel.org_id == tenant_id,
            ChatMessageModel.channel_id.in_(allowed_ch_ids),
        )
        .order_by(ChatMessageModel.created_at.desc())
        .all()
    )
    matched: List[Dict[str, Any]] = []
    for r in rows:
        haystack = " ".join([
            r.body or "",
            r.sender_name or "",
            r.shared_artifact_id or "",
            getattr(r, "attachment_name", None) or "",
        ]).lower()
        if needle in haystack:
            matched.append(_redact_message_for_user(r.to_dict(), current_user))
            if len(matched) >= limit:
                break
    return {"query": q, "results": matched, "total": len(matched)}


@router.post("/channels/{channel_id}/messages")
async def post_channel_message(
    channel_id: str,
    req: SendMessageRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ch, member = _ensure_channel_access(db, channel_id, current_user, tenant_id, enroll_public=True)
    if canonical_role(current_user.role) == "EMPLOYEE" and (ch.channel_type != "DIRECT" or not member):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Employee accounts can only respond inside direct verification channels they belong to.",
        )
    if (getattr(ch, "announcement_only", False) or ch.channel_type == "ANNOUNCEMENT") and not (
        canonical_role(current_user.role) in ANNOUNCEMENT_POSTER_ROLES
        or (member and member.role_in_channel == "OWNER")
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Announcement channel allows posts only from channel owners, L3+ Analysts, or SOC Managers.",
        )

    client_msg_id = (req.client_message_id or req.clientMessageId or "").strip() or None
    if client_msg_id:
        existing = (
            db.query(ChatMessageModel)
            .filter(
                ChatMessageModel.channel_id == ch.id,
                ChatMessageModel.org_id == tenant_id,
                ChatMessageModel.sender_id == current_user.id,
                ChatMessageModel.client_message_id == client_msg_id,
            )
            .first()
        )
        if existing:
            return _redact_message_for_user(existing.to_dict(), current_user)

    reply_to_id = (req.reply_to_message_id or req.replyToMessageId or "").strip() or None
    if reply_to_id:
        parent = (
            db.query(ChatMessageModel)
            .filter(
                ChatMessageModel.id == reply_to_id,
                ChatMessageModel.channel_id == ch.id,
                ChatMessageModel.org_id == tenant_id,
            )
            .first()
        )
        if not parent:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Referenced replyToMessageId not found in this channel.",
            )

    art_type_raw = req.shared_artifact_type or req.sharedArtifactType
    art_id_raw = req.shared_artifact_id or req.sharedArtifactId
    art_payload_raw = req.shared_artifact_payload or req.sharedArtifactPayload

    norm_art_type = None
    norm_art_id = None
    norm_art_payload: Dict[str, Any] = {}
    if art_type_raw:
        norm_art_type, norm_art_id, norm_art_payload = _resolve_verified_artifact(
            db, tenant_id, art_type_raw, art_id_raw, art_payload_raw, current_user=current_user
        )

    msg_type = (req.message_type or req.messageType or ("SHARED_REPORT" if norm_art_type == "INVESTIGATION_REPORT" else "SHARED_ARTIFACT" if norm_art_type else "TEXT")).strip().upper()
    clean_body = sanitize_engine_brand((req.body or "").strip())
    if not clean_body and not norm_art_type:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Message body or shared artifact is required.",
        )

    mentioned_ids = _extract_mentions(db, tenant_id, clean_body, req.mentions)
    now = _utc_now()
    msg = ChatMessageModel(
        id=f"MSG-{uuid.uuid4().hex[:8].upper()}",
        channel_id=ch.id,
        org_id=tenant_id,
        sender_id=current_user.id,
        sender_name=current_user.name or current_user.email,
        sender_role=current_user.role,
        body=clean_body,
        message_type=msg_type,
        shared_artifact_type=norm_art_type,
        shared_artifact_id=norm_art_id,
        shared_artifact_payload_json=json.dumps(norm_art_payload),
        reply_to_message_id=reply_to_id,
        mentions_json=json.dumps(mentioned_ids),
        client_message_id=client_msg_id,
        created_at=now,
    )
    ch.last_message_at = now
    if member:
        member.last_read_at = now
    db.add(msg)
    db.commit()
    db.refresh(msg)

    _dispatch_chat_notifications(db, tenant_id, current_user, ch, msg, mentioned_ids)

    if norm_art_type:
        log_audit_event(
            db=db,
            actor=current_user.name or current_user.email,
            actor_role=current_user.role,
            action="INTERNAL_ARTIFACT_SHARED",
            entity_type=norm_art_type,
            entity_id=norm_art_id or "CSQL_QUERY",
            metadata={"channelId": ch.id, "messageId": msg.id},
            org_id=tenant_id,
        )

    msg_dict = msg.to_dict()
    await _push_realtime_chat_event(tenant_id, msg_dict)
    return msg_dict


@router.post("/channels/{channel_id}/attachments")
async def upload_channel_attachment(
    channel_id: str,
    file: UploadFile = File(...),
    body: str = Form(""),
    reply_to_message_id: Optional[str] = Form(None),
    client_message_id: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ch, member = _ensure_channel_access(db, channel_id, current_user, tenant_id, enroll_public=True)
    if canonical_role(current_user.role) == "EMPLOYEE" and (ch.channel_type != "DIRECT" or not member):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Employee accounts can only respond inside direct verification channels they belong to.",
        )
    if (getattr(ch, "announcement_only", False) or ch.channel_type == "ANNOUNCEMENT") and not (
        canonical_role(current_user.role) in ANNOUNCEMENT_POSTER_ROLES
        or (member and member.role_in_channel == "OWNER")
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Announcement channel allows uploads only from authorized posters.",
        )
    if client_message_id:
        existing = (
            db.query(ChatMessageModel)
            .filter(
                ChatMessageModel.channel_id == ch.id,
                ChatMessageModel.org_id == tenant_id,
                ChatMessageModel.sender_id == current_user.id,
                ChatMessageModel.client_message_id == client_message_id.strip(),
            )
            .first()
        )
        if existing:
            return existing.to_dict()

    content = await file.read()
    if len(content) == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Attachment file is empty.")
    if len(content) > MAX_CHAT_ATTACHMENT_BYTES:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Attachment exceeds 10 MB limit.")

    orig_name = Path(file.filename or "upload.bin").name[:180]
    ext = Path(orig_name).suffix.lower()
    sha256_hex = hashlib.sha256(content).hexdigest()

    is_executable_magic = content.startswith(b"MZ") or content.startswith(b"\x7fELF")
    if ext in BLOCKED_CHAT_EXTENSIONS or is_executable_magic or ext not in SAFE_CHAT_EXTENSIONS:
        att_status = "QUARANTINED"
        dest_dir = CHAT_ATTACHMENT_DIR / "_quarantine" / tenant_id
    else:
        att_status = "VERIFIED"
        dest_dir = CHAT_ATTACHMENT_DIR / tenant_id
    dest_dir.mkdir(parents=True, exist_ok=True)
    safe_name = f"{sha256_hex[:16]}_{re.sub(r'[^A-Za-z0-9_.-]', '_', orig_name)}"
    (dest_dir / safe_name).write_bytes(content)

    now = _utc_now()
    clean_body = sanitize_engine_brand((body or f"Uploaded attachment: {orig_name} ({att_status})").strip())
    msg = ChatMessageModel(
        id=f"MSG-{uuid.uuid4().hex[:8].upper()}",
        channel_id=ch.id,
        org_id=tenant_id,
        sender_id=current_user.id,
        sender_name=current_user.name or current_user.email,
        sender_role=current_user.role,
        body=clean_body,
        message_type="TEXT",
        reply_to_message_id=reply_to_message_id.strip() if reply_to_message_id else None,
        client_message_id=client_message_id.strip() if client_message_id else None,
        attachment_name=orig_name,
        attachment_mime=(file.content_type or "application/octet-stream")[:120],
        attachment_size=len(content),
        attachment_sha256=sha256_hex,
        attachment_status=att_status,
        created_at=now,
    )
    ch.last_message_at = now
    if member:
        member.last_read_at = now
    db.add(msg)
    db.commit()
    db.refresh(msg)

    log_audit_event(
        db=db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="CHAT_ATTACHMENT_UPLOADED",
        entity_type="CHAT_ATTACHMENT",
        entity_id=msg.id,
        metadata={"channelId": ch.id, "fileName": orig_name, "sha256": sha256_hex, "status": att_status},
        org_id=tenant_id,
    )
    msg_dict = msg.to_dict()
    await _push_realtime_chat_event(tenant_id, msg_dict)
    return msg_dict


@router.get("/attachments/{message_id}/download")
def download_channel_attachment(
    message_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    msg = (
        db.query(ChatMessageModel)
        .filter(ChatMessageModel.id == message_id, ChatMessageModel.org_id == tenant_id)
        .first()
    )
    if not msg or not getattr(msg, "attachment_name", None):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chat attachment not found")
    _ensure_channel_access(db, msg.channel_id, current_user, tenant_id, enroll_public=False)
    if msg.attachment_status == "QUARANTINED":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Attachment was quarantined by malware/extension policy and cannot be downloaded directly.",
        )
    safe_name = f"{msg.attachment_sha256[:16]}_{re.sub(r'[^A-Za-z0-9_.-]', '_', msg.attachment_name)}"
    target_path = CHAT_ATTACHMENT_DIR / tenant_id / safe_name
    if not target_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Stored attachment file missing on disk.")
    return FileResponse(path=target_path, filename=msg.attachment_name, media_type=msg.attachment_mime or "application/octet-stream")


@router.post("/share")
async def one_click_share_artifact(
    req: ShareArtifactRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    art_type_raw = req.artifact_type or req.artifactType or ""
    art_id_raw = req.artifact_id or req.artifactId
    recipient_ids = list(req.recipient_user_ids if req.recipient_user_ids is not None else (req.recipientUserIds or []))
    channel_ids = list(req.channel_ids if req.channel_ids is not None else (req.channelIds or []))

    if not recipient_ids and not channel_ids:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide at least one recipient_user_id or channel_id to share an artifact.",
        )

    norm_art_type, norm_art_id, art_payload = _resolve_verified_artifact(
        db, tenant_id, art_type_raw, art_id_raw, req.payload, current_user=current_user
    )
    users_map = _get_org_users_map(db, tenant_id, recipient_ids)

    target_channels: List[ChatChannelModel] = []
    for uid in recipient_ids:
        dm_ch = _open_or_create_direct_channel(db, tenant_id, current_user, users_map[uid])
        if all(c.id != dm_ch.id for c in target_channels):
            target_channels.append(dm_ch)

    for cid in channel_ids:
        ch, _ = _ensure_channel_access(db, cid, current_user, tenant_id, enroll_public=True)
        if all(c.id != ch.id for c in target_channels):
            target_channels.append(ch)

    msg_type = "SHARED_REPORT" if norm_art_type == "INVESTIGATION_REPORT" else "SHARED_ARTIFACT"
    clean_note = sanitize_engine_brand((req.note or f"Shared {norm_art_type}: {norm_art_id or ''}").strip())

    now = _utc_now()
    created_messages: List[Dict[str, Any]] = []
    for ch in target_channels:
        msg = ChatMessageModel(
            id=f"MSG-{uuid.uuid4().hex[:8].upper()}",
            channel_id=ch.id,
            org_id=tenant_id,
            sender_id=current_user.id,
            sender_name=current_user.name or current_user.email,
            sender_role=current_user.role,
            body=clean_note,
            message_type=msg_type,
            shared_artifact_type=norm_art_type,
            shared_artifact_id=norm_art_id,
            shared_artifact_payload_json=json.dumps(art_payload),
            created_at=now,
        )
        ch.last_message_at = now
        sender_member = (
            db.query(ChatChannelMemberModel)
            .filter(ChatChannelMemberModel.channel_id == ch.id, ChatChannelMemberModel.user_id == current_user.id)
            .first()
        )
        if sender_member:
            sender_member.last_read_at = now
        db.add(msg)
        db.flush()
        msg_dict = msg.to_dict()
        created_messages.append(msg_dict)
        await _push_realtime_chat_event(tenant_id, msg_dict)

    db.commit()

    log_audit_event(
        db=db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="INTERNAL_ARTIFACT_SHARED",
        entity_type=norm_art_type,
        entity_id=norm_art_id or "CSQL_QUERY",
        metadata={
            "recipientUserIds": recipient_ids,
            "channelIds": [c.id for c in target_channels],
            "messageIds": [m["id"] for m in created_messages],
        },
        org_id=tenant_id,
    )

    return {
        "shared": True,
        "artifactType": norm_art_type,
        "artifactId": norm_art_id,
        "channelIds": [c.id for c in target_channels],
        "messages": created_messages,
    }


@router.post("/channels/{channel_id}/read")
def mark_channel_read(
    channel_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ch, member = _ensure_channel_access(db, channel_id, current_user, tenant_id, enroll_public=True)
    if canonical_role(current_user.role) == "EMPLOYEE" and (ch.channel_type != "DIRECT" or not member):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Employee accounts can only respond inside direct verification channels they belong to.",
        )
    now = _utc_now()
    if member:
        member.last_read_at = now
        db.commit()
    return {
        "channelId": ch.id,
        "readAt": now.isoformat(),
        "unreadCount": 0,
    }


@router.get("/unread")
def get_unread_summary(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    channels = list_channels(db=db, current_user=current_user, tenant_id=tenant_id)
    by_channel = {c["id"]: c["unreadCount"] for c in channels if c.get("unreadCount", 0) > 0}
    return {
        "totalUnread": sum(by_channel.values()),
        "byChannel": by_channel,
    }


@router.get("/presence")
def list_presence(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rows = db.query(ChatPresenceModel).filter(ChatPresenceModel.org_id == tenant_id).all()
    return [
        {
            "userId": r.user_id,
            "orgId": r.org_id,
            "status": r.status,
            "lastSeenAt": r.last_seen_at.isoformat() if r.last_seen_at else None,
        }
        for r in rows
    ]


@router.put("/presence")
def update_presence(
    req: PresenceUpdateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    st = (req.status or "ONLINE").strip().upper()
    if st not in {"ONLINE", "BUSY", "AWAY", "OFFLINE"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Presence status must be ONLINE, BUSY, AWAY, or OFFLINE.")
    now = _utc_now()
    row = db.query(ChatPresenceModel).filter(ChatPresenceModel.user_id == current_user.id).first()
    if not row:
        row = ChatPresenceModel(user_id=current_user.id, org_id=tenant_id, status=st, last_seen_at=now)
        db.add(row)
    else:
        row.org_id = tenant_id
        row.status = st
        row.last_seen_at = now
    db.commit()
    return {
        "userId": row.user_id,
        "orgId": row.org_id,
        "status": row.status,
        "lastSeenAt": row.last_seen_at.isoformat() if row.last_seen_at else None,
    }


@router.get("/notification-preferences")
def get_notification_preferences(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    pref = db.query(NotificationPreferenceModel).filter(NotificationPreferenceModel.user_id == current_user.id).first()
    if not pref:
        return {
            "userId": current_user.id,
            "orgId": tenant_id,
            "chatMentions": True,
            "directMessages": True,
            "warRoomAlerts": True,
            "emailDigest": False,
        }
    return {
        "userId": pref.user_id,
        "orgId": pref.org_id,
        "chatMentions": bool(pref.chat_mentions),
        "directMessages": bool(pref.direct_messages),
        "warRoomAlerts": bool(pref.war_room_alerts),
        "emailDigest": bool(pref.email_digest),
    }


@router.put("/notification-preferences")
def update_notification_preferences(
    req: NotificationPreferenceUpdateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    pref = db.query(NotificationPreferenceModel).filter(NotificationPreferenceModel.user_id == current_user.id).first()
    if not pref:
        pref = NotificationPreferenceModel(user_id=current_user.id, org_id=tenant_id)
        db.add(pref)
    if req.chatMentions is not None:
        pref.chat_mentions = bool(req.chatMentions)
    if req.directMessages is not None:
        pref.direct_messages = bool(req.directMessages)
    if req.warRoomAlerts is not None:
        pref.war_room_alerts = bool(req.warRoomAlerts)
    if req.emailDigest is not None:
        pref.email_digest = bool(req.emailDigest)
    db.commit()
    return get_notification_preferences(db=db, current_user=current_user, tenant_id=tenant_id)
