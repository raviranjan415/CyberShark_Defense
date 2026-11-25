import datetime
import re
import time
from typing import Dict, List, Any, Optional
from backend.engine.event_store import event_store


class NaturalLanguageSearchEngine:
    """
    Schema-Aware Natural-Language Query Planner and Grounded Execution Engine.
    Dynamically discovers hosts/users from actual indexed EventStore metadata
    (zero hardcoded hostnames or usernames, zero artificial confidence scores).
    """
    def __init__(self):
        pass

    def parse_and_execute(self, query: str, org_id: Optional[str] = None) -> Dict[str, Any]:
        start_time = time.perf_counter()
        q_lower = (query or "").lower().strip()

        entities = []
        filters: Dict[str, Any] = {}
        interpreted_intent = "General Security Investigation"

        # 1. Extract IPv4 Addresses
        ip_matches = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", query)
        if ip_matches:
            filters["source_ip"] = ip_matches[0]
            entities.append({"type": "IP", "value": ip_matches[0]})

        # 2. Dynamically resolve hostnames from EventStore index (zero hardcoded hostnames)
        with event_store.lock:
            indexed_hosts = [h for h in event_store._indexes["host"].keys() if h]
            indexed_users = [u for u in event_store._indexes["user"].keys() if u]

        for host in indexed_hosts:
            if host in q_lower:
                filters["host"] = host
                entities.append({"type": "ASSET", "value": host.upper()})
                break

        # 3. Dynamically resolve users from EventStore index (zero hardcoded usernames)
        for user in indexed_users:
            if user in q_lower:
                filters["user"] = user
                entities.append({"type": "USER", "value": user})
                break

        # 4. Extract Severity
        for sev in ("critical", "high", "medium", "low", "info"):
            if sev in q_lower:
                filters["severity"] = sev
                entities.append({"type": "SEVERITY", "value": sev.upper()})
                break

        # 5. Extract Time Window
        now = datetime.datetime.now(datetime.timezone.utc)
        if "30 minute" in q_lower or "30m" in q_lower:
            start_epoch = (now - datetime.timedelta(minutes=30)).timestamp()
            entities.append({"type": "TIME_RANGE", "value": "Last 30 Minutes"})
        elif "hour" in q_lower or "60 minute" in q_lower:
            h_match = re.search(r"(\d+)\s*hour", q_lower)
            hours = int(h_match.group(1)) if h_match else 1
            start_epoch = (now - datetime.timedelta(hours=hours)).timestamp()
            entities.append({"type": "TIME_RANGE", "value": f"Last {hours} Hours"})
        else:
            start_epoch = (now - datetime.timedelta(hours=24)).timestamp()
            entities.append({"type": "TIME_RANGE", "value": "Last 24 Hours"})

        # 6. Intent Classification
        text_query = None
        if "failed login" in q_lower or "brute force" in q_lower or "fail" in q_lower:
            interpreted_intent = "Correlated Authentication Failures"
            filters["event_type"] = "Failed Login"
        elif "powershell" in q_lower or "script" in q_lower or "process" in q_lower:
            interpreted_intent = "Suspicious Process & Script Execution"
            text_query = "powershell"
        elif "port scan" in q_lower or "sweep" in q_lower:
            interpreted_intent = "Reconnaissance & Port Scan Sweeps"
        else:
            stop_words = {"show", "find", "search", "events", "logs", "from", "in", "the", "last", "during", "all", "where", "with", "for", "to"}
            tokens = [w for w in re.findall(r"[a-zA-Z0-9_\-]+", q_lower) if w not in stop_words and w not in filters.values()]
            if tokens:
                text_query = " ".join(tokens)

        # 7. Execute against EventStore
        events, total_count = event_store.query_events(
            query=text_query,
            severity=filters.get("severity"),
            source=filters.get("source"),
            host=filters.get("host"),
            user=filters.get("user"),
            source_ip=filters.get("source_ip"),
            org_id=org_id,
            start_epoch=start_epoch,
            limit=50,
        )

        execution_time_ms = round((time.perf_counter() - start_time) * 1000, 2)
        grounding_ids = [ev["id"] for ev in events]

        results = [
            {
                "id": ev["id"],
                "type": "EVIDENCE",
                "title": f"{ev.get('eventType', 'Security Event')} on {ev.get('host', 'Unknown')}",
                "subtitle": f"{ev.get('source', '')} | User: {ev.get('user', 'N/A')} | Src: {ev.get('sourceIp', 'N/A')} | Time: {ev.get('timestamp', '')}",
                "severity": ev.get("severity", "info"),
                "linkUrl": f"/logs?query={ev['id']}",
                "rawEvent": ev,
            }
            for ev in events
        ]

        return {
            "query": query,
            "interpretedIntent": interpreted_intent,
            "interpreted_intent": interpreted_intent,
            "extractedEntities": entities,
            "query_plan": {"filters": filters, "textQuery": text_query, "orgId": org_id},
            "evidenceGroundingIds": grounding_ids,
            "matching_events": events,
            "results": results,
            "totalCount": total_count,
            "records_examined": event_store.count(),
            "executionTimeMs": execution_time_ms,
            "execution_time_ms": execution_time_ms,
        }


nl_search_engine = NaturalLanguageSearchEngine()
