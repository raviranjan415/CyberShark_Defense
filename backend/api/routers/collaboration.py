"""
CyberShark Defense — Internal SOC Chat & Secure Artifact Sharing Channel.
Enables analysts within the same tenant organization to collaborate via Direct
Messages, Team Channels, and Investigation War-Rooms, sharing verified AI Inventory
Reports, Incidents, Evidence, Asset Inventories, and CSQL Queries internally.
"""

import datetime
import json
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, get_current_user, verify_tenant_access
from backend.database.models import (
    AssetModel,
    ChatChannelMemberModel,
    ChatChannelModel,
    ChatMessageModel,
    EvidenceModel,
    IncidentModel,
    InvestigationInventoryReportModel,
    InvestigationModel,
    UserModel,
)
from backend.database.session import get_db
from backend.engine.audit_logger import log_audit_event
from backend.infrastructure.redis import redis_service
from backend.inventory.base import sanitize_engine_brand

router = APIRouter(prefix="/collaboration", tags=["SOC Collaboration & Internal Sharing"])

ALLOWED_CHANNEL_TYPES = {"DIRECT", "TEAM", "INVESTIGATION"}
ALLOWED_ARTIFACT_TYPES = {
    "INVESTIGATION_REPORT",
    "INCIDENT",
    "EVIDENCE",
    "ASSET_INVENTORY",
    "CSQL_QUERY",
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
    if ch.channel_type == "DIRECT" or ch.is_private:
        if not member:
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
) -> tuple[str, Optional[str], Dict[str, Any]]:
    a_type = (artifact_type or "").strip().upper()
    if a_type not in ALLOWED_ARTIFACT_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid artifact_type '{artifact_type}'. Must be one of {sorted(ALLOWED_ARTIFACT_TYPES)}.",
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
    return [
        {
            "id": u.id,
            "orgId": u.org_id,
            "name": u.name,
            "email": u.email,
            "role": u.role,
            "department": u.department,
            "status": u.status,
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
        elif not ch.is_private and ch.channel_type in ("TEAM", "INVESTIGATION"):
            visible.append(ch)

    visible.sort(
        key=lambda c: _as_utc(c.last_message_at or c.created_at) or datetime.datetime.min.replace(tzinfo=datetime.timezone.utc),
        reverse=True,
    )
    return [_enrich_channel(db, ch, current_user.id) for ch in visible]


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
            detail=f"Invalid channel_type '{ch_type}'. Must be DIRECT, TEAM, or INVESTIGATION.",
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
    default_name = (
        f"War-Room: {inv_id or inc_id}" if ch_type == "INVESTIGATION" else f"SOC Team Channel ({ch_id})"
    )
    ch = ChatChannelModel(
        id=ch_id,
        org_id=tenant_id,
        name=sanitize_engine_brand((req.name or default_name).strip())[:120],
        channel_type=ch_type,
        investigation_id=inv_id,
        incident_id=inc_id,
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
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ch, _ = _ensure_channel_access(db, channel_id, current_user, tenant_id, enroll_public=False)
    q = (
        db.query(ChatMessageModel)
        .filter(ChatMessageModel.channel_id == ch.id, ChatMessageModel.org_id == tenant_id)
    )
    total = q.count()
    rows = (
        q.order_by(ChatMessageModel.created_at.asc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "channel": _enrich_channel(db, ch, current_user.id),
        "messages": [r.to_dict() for r in rows],
        "total": total,
        "hasMore": (offset + len(rows)) < total,
    }


@router.post("/channels/{channel_id}/messages")
async def post_channel_message(
    channel_id: str,
    req: SendMessageRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ch, member = _ensure_channel_access(db, channel_id, current_user, tenant_id, enroll_public=True)

    art_type_raw = req.shared_artifact_type or req.sharedArtifactType
    art_id_raw = req.shared_artifact_id or req.sharedArtifactId
    art_payload_raw = req.shared_artifact_payload or req.sharedArtifactPayload

    norm_art_type = None
    norm_art_id = None
    norm_art_payload: Dict[str, Any] = {}
    if art_type_raw:
        norm_art_type, norm_art_id, norm_art_payload = _resolve_verified_artifact(
            db, tenant_id, art_type_raw, art_id_raw, art_payload_raw
        )

    msg_type = (req.message_type or req.messageType or ("SHARED_REPORT" if norm_art_type == "INVESTIGATION_REPORT" else "SHARED_ARTIFACT" if norm_art_type else "TEXT")).strip().upper()
    clean_body = sanitize_engine_brand((req.body or "").strip())
    if not clean_body and not norm_art_type:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Message body or shared artifact is required.",
        )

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
        created_at=now,
    )
    ch.last_message_at = now
    if member:
        member.last_read_at = now
    db.add(msg)
    db.commit()
    db.refresh(msg)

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
        db, tenant_id, art_type_raw, art_id_raw, req.payload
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
