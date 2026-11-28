from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, get_current_user
from backend.database.models import NotificationModel, UserModel
from backend.database.session import get_db


router = APIRouter(prefix="/notifications", tags=["Notifications"])


@router.get("")
def list_notifications(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    notifications = db.query(NotificationModel).filter(
        NotificationModel.org_id == tenant_id,
        NotificationModel.recipient_id == current_user.id,
    ).order_by(NotificationModel.created_at.desc()).all()
    return [notification.to_dict() for notification in notifications]


@router.post("/{notification_id}/read")
def mark_notification_read(
    notification_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    notification = db.query(NotificationModel).filter(
        NotificationModel.id == notification_id,
        NotificationModel.org_id == tenant_id,
        NotificationModel.recipient_id == current_user.id,
    ).first()
    if not notification:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
    notification.read_status = "READ"
    db.commit()
    db.refresh(notification)
    return notification.to_dict()
