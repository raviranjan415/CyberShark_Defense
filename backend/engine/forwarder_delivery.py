"""Receipt protocol v2. Terminal acknowledgement follows durable storage.

A process lock serializes receipts on this standalone server. Deploy multiple
receivers only after replacing this mechanism with a shared transactional inbox.
"""

import datetime as dt
import hashlib
import json
import threading

from fastapi import HTTPException

from backend.api.routers.ingest import ingest_canonical_events
from backend.database.models import ForwarderReceiptModel, PendingDetectionModel
from backend.engine.event_store import event_store
from backend.engine.source_monitor import observe

delivery_lock = threading.RLock()


def scoped_id(org, endpoint, source_id):
    return (
        "FWE-"
        + hashlib.sha256(json.dumps([org, endpoint, source_id]).encode()).hexdigest()
    )


def deliver(db, fwd, events):
    ids = [e.get("id") for e in events]
    if any(not isinstance(i, str) or not 1 <= len(i) <= 256 for i in ids):
        raise HTTPException(
            422, "Receipt protocol requires a stable string id on every event"
        )
    # Source identity is the enrolled endpoint, never client-provided tenant or agent fields.
    keys = [scoped_id(fwd.org_id, fwd.id, i) for i in ids]
    indexed, quarantined = set(), set()
    docs = {}
    receipts = {
        r.id: r
        for r in db.query(ForwarderReceiptModel).filter(
            ForwarderReceiptModel.id.in_(keys)
        )
    }
    fingerprints = {}
    for key, ev in zip(keys, events):
        receipt = receipts.get(key)
        fp = hashlib.sha256(
            json.dumps(
                ev, sort_keys=True, separators=(",", ":"), allow_nan=False
            ).encode()
        ).hexdigest()
        if (
            receipt and receipt.payload_sha256 and receipt.payload_sha256 != fp
        ) or fingerprints.setdefault(key, fp) != fp:
            raise HTTPException(
                409,
                "An existing source event ID has different content. Inspect the source before replay.",
            )

        if receipt:
            (quarantined if receipt.disposition == "QUARANTINED" else indexed).add(key)
            continue
        if key in docs:
            continue
        raw = dict(ev)
        raw.update(
            id=key,
            event_id=key,
            sourceEventId=ev["id"],
            org_id=fwd.org_id,
            orgId=fwd.org_id,
            agent_id=fwd.id,
            forwarderId=fwd.id,
            deviceId=fwd.assigned_asset_id or fwd.id,
            source_type="ENDPOINT_FORWARDER",
            sourceType="ENDPOINT_FORWARDER",
        )
        raw["deliveryDigest"] = fp
        docs[key] = (raw, ev)
    newly_indexed = newly_quarantined = 0
    if docs:
        res = ingest_canonical_events(
            [raw for raw, _ in docs.values()],
            org_id=fwd.org_id,
            default_source="Windows"
            if "win" in fwd.os_type.lower()
            else "Linux/Syslog",
            default_source_type="ENDPOINT_FORWARDER",
            default_hostname=fwd.hostname,
            default_os_type=fwd.os_type,
            default_agent_id=fwd.id,
            device_id=fwd.assigned_asset_id or fwd.id,
            ingest_channel="FORWARDER_HTTP",
            strict_forwarder=True,
        )
        accepted = set(res["acceptedIds"]) | set(res["duplicateIds"])
        rejected = set(res["rejectedIds"])
        normalized = {d["id"]: d for d in res["persistedDocs"]}
        observed = []
        for key, (raw, original) in docs.items():
            if key in accepted:
                doc = normalized.get(key) or event_store.get_event_by_id(key)
                if (
                    not doc
                    or doc.get("orgId") != fwd.org_id
                    or doc.get("forwarderId") != fwd.id
                    or doc.get("deliveryDigest") != fingerprints[key]
                ):
                    raise HTTPException(
                        409, "Cached event does not match the pending delivery"
                    )
                db.add(
                    PendingDetectionModel(
                        event_id=key,
                        org_id=fwd.org_id,
                        forwarder_id=fwd.id,
                        document=json.dumps(doc),
                    )
                )
                observed.append(doc)
                indexed.add(key)
                newly_indexed += 1
                disposition = "INDEXED"
            elif key in rejected:
                quarantined.add(key)
                newly_quarantined += 1
                disposition = "QUARANTINED"
            else:
                continue
            db.add(
                ForwarderReceiptModel(
                    id=key,
                    org_id=fwd.org_id,
                    forwarder_id=fwd.id,
                    source_event_id=original["id"],
                    payload_sha256=fingerprints[key],
                    disposition=disposition,
                    raw_payload=json.dumps(original)
                    if disposition == "QUARANTINED"
                    else None,
                    reason="Normalization rejected the payload"
                    if disposition == "QUARANTINED"
                    else None,
                )
            )
        observe(db, fwd, observed, dt.datetime.now(dt.timezone.utc))
    # Preserve input order, including exact duplicates within the batch.
    outcomes = [
        {
            "sourceId": sid,
            "eventId": key,
            "status": "INDEXED"
            if key in indexed
            else "QUARANTINED"
            if key in quarantined
            else "RETRY",
        }
        for sid, key in zip(ids, keys)
    ]
    return outcomes, newly_indexed, newly_quarantined
