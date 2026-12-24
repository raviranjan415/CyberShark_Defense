"""Single/multi-worker evaluation loop. Job creation shares the receipt transaction."""

import asyncio
import datetime as dt
import json
import logging
import threading

from backend.config import settings
from backend.database.models import ForwarderModel, PendingDetectionModel as Job
from backend.database.session import SessionLocal
from backend.engine.detection_engine import detection_engine, strict_evaluation
from backend.engine.forwarder_delivery import delivery_lock
from backend.engine.source_monitor import sweep
from backend.infrastructure.redis import redis_service

log = logging.getLogger(__name__)
worker_lock = threading.Lock()
MAX_ATTEMPTS = 5


def drain(ids=None, limit=250):
    # When Redis is enabled in multi-worker Postgres deployments, serialize background drains with advisory lock
    with worker_lock, SessionLocal() as db:
        now = dt.datetime.now(dt.timezone.utc)
        query = db.query(Job).filter(Job.due_at <= now, Job.attempts < MAX_ATTEMPTS)
        if ids is not None:
            query = query.filter(Job.event_id.in_(ids))
        if settings.DATABASE_URL.startswith("postgresql"):
            query = query.with_for_update(skip_locked=True)
        jobs = query.order_by(Job.created_at, Job.event_id).limit(limit).all()
        if not jobs:
            return
        evaluated_fwds = set()
        for row in jobs:
            token = strict_evaluation.set(row.event_id)
            try:
                detection_engine.process_event(json.loads(row.document))
            except Exception as exc:
                row.attempts += 1
                row.last_error = type(exc).__name__
                row.due_at = now + dt.timedelta(seconds=min(300, 5 * 2**row.attempts))
                log.exception("Detection evaluation pending for %s", row.event_id)
            else:
                if row.forwarder_id:
                    evaluated_fwds.add(row.forwarder_id)
                db.delete(row)
            finally:
                strict_evaluation.reset(token)
        if evaluated_fwds:
            eval_now = dt.datetime.now(dt.timezone.utc)
            db.query(ForwarderModel).filter(ForwarderModel.id.in_(evaluated_fwds)).update(
                {ForwarderModel.last_evaluated_at: eval_now},
                synchronize_session=False,
            )
        db.commit()


def evaluate_batch(ids):
    # Dispatch only after the receipt response, outside the device lifecycle lock.
    try:
        drain(ids, limit=len(ids))
    except Exception:
        log.exception("Detection work retained for background recovery")


def tick():
    if settings.REDIS_ENABLED and not redis_service.acquire_scheduler_lock("detection_delivery_tick", ttl_seconds=12):
        return
    with delivery_lock, SessionLocal() as db:
        sweep(db)
    drain()


async def maintenance():
    while True:
        try:
            await asyncio.to_thread(tick)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("Collection health maintenance failed")
        await asyncio.sleep(15)
