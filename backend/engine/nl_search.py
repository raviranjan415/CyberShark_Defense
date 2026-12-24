import datetime
import re
import time
from typing import Any, Dict, List, Optional

from backend.engine.csql_engine import csql_engine
from backend.engine.event_store import event_store

_NL_STOP_WORDS = {
    "show", "find", "search", "get", "list", "give", "me", "events", "event",
    "logs", "log", "alerts", "alert", "from", "in", "on", "at", "by", "the",
    "last", "past", "during", "all", "where", "with", "for", "to", "of", "and",
    "or", "any", "recent", "suspicious", "activity", "attempts", "attempt",
    "minutes", "minute", "hours", "hour", "days", "day", "top", "count",
}


class NaturalLanguageSearchEngine:
    """
    Schema-Aware Natural-Language Query Planner, NL-to-CSQL Translator, and Grounded Execution Engine.
    Dynamically discovers hosts/users from EventStore metadata and compiles valid Stage 3A CSQL
    verified through csql_engine.parse() (zero hardcoded hosts/users, zero mock telemetry).
    """

    def __init__(self):
        pass

    def translate_to_csql(self, query: str, org_id: Optional[str] = None) -> Dict[str, Any]:
        raw_q = (query or "").strip()
        q_lower = raw_q.lower()

        entities: List[Dict[str, Any]] = []
        filters: Dict[str, Any] = {}
        predicates: List[str] = []
        interpreted_intent = "General Security Investigation"
        explanation_parts: List[str] = []

        # 1. Extract MITRE ATT&CK Technique IDs (e.g., T1059.001, T1110)
        mitre_matches = re.findall(r"\b(T\d{4}(?:\.\d{3})?)\b", raw_q, flags=re.IGNORECASE)
        if mitre_matches:
            tech = mitre_matches[0].upper()
            filters["mitre"] = tech
            entities.append({"type": "MITRE", "value": tech})
            predicates.append(f'mitre="{tech}"')
            explanation_parts.append(f"MITRE technique {tech}")

        # 2. Extract Upload Batch ID (e.g., UPL-ABCDEF12 or batch_id=...)
        batch_match = re.search(r"\b(UPL-[A-Z0-9]{4,})\b", raw_q, flags=re.IGNORECASE)
        if batch_match:
            bid = batch_match.group(1).upper()
            filters["batch_id"] = bid
            entities.append({"type": "BATCH", "value": bid})
            predicates.append(f'batch_id="{bid}"')
            explanation_parts.append(f"upload batch {bid}")

        # 3. Extract IPv4 Addresses / CIDR
        cidr_matches = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b", raw_q)
        ip_matches = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", raw_q)
        if cidr_matches:
            cidr = cidr_matches[0]
            filters["source_ip"] = cidr
            entities.append({"type": "IP_CIDR", "value": cidr})
            predicates.append(f'cidrmatch("{cidr}", src_ip)')
            explanation_parts.append(f"source CIDR {cidr}")
        elif ip_matches:
            ip = ip_matches[0]
            filters["source_ip"] = ip
            entities.append({"type": "IP", "value": ip})
            predicates.append(f'(src_ip="{ip}" OR dst_ip="{ip}")')
            explanation_parts.append(f"IP address {ip}")

        # 4. Dynamically resolve hostnames and users from EventStore index
        with event_store.lock:
            indexed_hosts = [h for h in event_store._indexes["host"].keys() if h]
            indexed_users = [u for u in event_store._indexes["user"].keys() if u]

        matched_host = None
        for host in indexed_hosts:
            if host in q_lower:
                matched_host = host
                filters["host"] = host
                entities.append({"type": "ASSET", "value": host.upper()})
                predicates.append(f'host="{host}"')
                explanation_parts.append(f"host {host}")
                break

        matched_user = None
        for user in indexed_users:
            if user in q_lower and user != matched_host:
                matched_user = user
                filters["user"] = user
                entities.append({"type": "USER", "value": user})
                predicates.append(f'user="{user}"')
                explanation_parts.append(f"user {user}")
                break

        # 5. Extract Severity
        for sev in ("critical", "high", "medium", "low", "info"):
            if re.search(rf"\b{sev}\b", q_lower):
                filters["severity"] = sev
                entities.append({"type": "SEVERITY", "value": sev.upper()})
                predicates.append(f'severity="{sev}"')
                explanation_parts.append(f"severity {sev}")
                break

        # 6. Extract Time Window
        now = datetime.datetime.now(datetime.timezone.utc)
        time_label = "Last 24 Hours"
        if "30 minute" in q_lower or "30m" in q_lower:
            start_epoch = (now - datetime.timedelta(minutes=30)).timestamp()
            time_label = "Last 30 Minutes"
        elif "hour" in q_lower or "60 minute" in q_lower:
            h_match = re.search(r"(\d+)\s*hour", q_lower)
            hours = int(h_match.group(1)) if h_match else 1
            start_epoch = (now - datetime.timedelta(hours=hours)).timestamp()
            time_label = f"Last {hours} Hours"
        elif "7 day" in q_lower or "week" in q_lower or "7d" in q_lower:
            start_epoch = (now - datetime.timedelta(days=7)).timestamp()
            time_label = "Last 7 Days"
        else:
            start_epoch = (now - datetime.timedelta(hours=24)).timestamp()
        entities.append({"type": "TIME_RANGE", "value": time_label})

        # 7. Domain Intent Classification -> Unified CSQL Clauses
        consumed_terms = set(filters.values())
        if "failed login" in q_lower or "brute force" in q_lower or "auth failure" in q_lower or "ssh" in q_lower or "fail" in q_lower:
            interpreted_intent = "Correlated Authentication Failures"
            filters["event_type"] = "Failed Login"
            if "ssh" in q_lower:
                predicates.append('(message contains "ssh" OR rule contains "sshd" OR rule contains "SSH")')
            predicates.append('(outcome="failure" OR event_type contains "Failed" OR rule contains "failed" OR message contains "Failed")')
            explanation_parts.append("authentication/login failures")
            consumed_terms.update({"failed", "login", "logins", "brute", "force", "auth", "failure", "ssh"})
        elif "powershell" in q_lower or "script" in q_lower:
            interpreted_intent = "Suspicious Process & Script Execution"
            predicates.append('(process contains "powershell" OR event_type contains "powershell" OR message contains "powershell" OR raw_event contains "powershell")')
            explanation_parts.append("PowerShell/script telemetry")
            consumed_terms.update({"powershell", "script", "process", "execution"})
        elif "fim" in q_lower or "file integrity" in q_lower or "file modification" in q_lower or "modified file" in q_lower:
            interpreted_intent = "File Integrity Monitoring Changes"
            predicates.append('(exists(file) OR source="CyberShark FIM" OR message contains "integrity")')
            explanation_parts.append("file integrity events")
            consumed_terms.update({"fim", "file", "integrity", "modification", "modifications", "modified", "changes"})
        elif "port scan" in q_lower or "sweep" in q_lower:
            interpreted_intent = "Reconnaissance & Port Scan Sweeps"
            predicates.append('(message contains "scan" OR event_type contains "scan" OR rule contains "scan")')
            explanation_parts.append("network reconnaissance/scan signals")
            consumed_terms.update({"port", "scan", "sweep"})
        elif not predicates:
            tokens = [
                w for w in re.findall(r"[a-zA-Z0-9_\-\.]+", q_lower)
                if w not in _NL_STOP_WORDS and w not in consumed_terms
            ]
            for tok in tokens[:5]:
                safe_tok = tok.replace('"', "")
                predicates.append(f'(message contains "{safe_tok}" OR raw_event contains "{safe_tok}" OR host="{safe_tok}")')
                explanation_parts.append(f"keyword '{safe_tok}'")

        base_filter_csql = "search " + (" AND ".join(predicates) if predicates else "*")

        # 8. Optional aggregation suffix when prompt asks for counts / top / by host / IP summary
        pipe_suffix = ""
        if "top source ip" in q_lower or "top src_ip" in q_lower or "top ips" in q_lower or "by source ip" in q_lower:
            pipe_suffix = " | top 10 src_ip"
            explanation_parts.append("ranked by top 10 source IPs")
        elif "by host" in q_lower or "per host" in q_lower:
            pipe_suffix = " | stats count by host | sort -count"
            explanation_parts.append("aggregated by host")
        elif "by user" in q_lower or "per user" in q_lower:
            pipe_suffix = " | stats count by user | sort -count"
            explanation_parts.append("aggregated by user")
        elif "by severity" in q_lower:
            pipe_suffix = " | stats count by severity | sort -count"
            explanation_parts.append("grouped by severity")

        generated_csql = f"{base_filter_csql}{pipe_suffix}"
        parsed = csql_engine.parse(generated_csql)
        if not parsed.get("valid"):
            safe_raw = raw_q.replace('"', "")
            base_filter_csql = f'search message contains "{safe_raw}"' if safe_raw else "search *"
            generated_csql = base_filter_csql
            parsed = csql_engine.parse(generated_csql)

        assumptions = [
            f"Time window resolved to '{time_label}' (bounded epoch filter enforced)",
            f"Tenant isolation scoped strictly to org_id='{org_id or 'ORG-CYBERSHARK'}'",
            "Compiled to validated CSQL v2.1 AST without raw database/SQL string interpolation",
        ]
        if not predicates:
            assumptions.append("No narrow entity matched; broadened to keyword/wildcard safety filter")

        explanation = (
            f"Compiled CSQL for {interpreted_intent} ({time_label}): "
            + (", ".join(explanation_parts) if explanation_parts else "all indexed telemetry")
            + f". Query: `{generated_csql}`"
        )
        return {
            "generatedCsql": generated_csql,
            "baseFilterCsql": base_filter_csql,
            "csqlValid": bool(parsed.get("valid")),
            "ast": parsed,
            "assumptions": assumptions,
            "explanation": explanation,
            "interpretedIntent": interpreted_intent,
            "entities": entities,
            "filters": filters,
            "timeLabel": time_label,
            "startEpoch": start_epoch,
            "orgId": org_id,
        }

    def parse_and_execute(self, query: str, org_id: Optional[str] = None) -> Dict[str, Any]:
        start_time = time.perf_counter()
        target_org = org_id or "ORG-CYBERSHARK"
        plan = self.translate_to_csql(query, org_id=target_org)

        # Always run base filter query so grounded event IDs & raw evidence rows stay populated
        base_exec = csql_engine.execute(
            plan["baseFilterCsql"],
            org_id=target_org,
            time_range=plan["timeLabel"],
            start_time_epoch=plan["startEpoch"],
            max_scan=2000,
        )
        events = (base_exec.get("results") or [])[:50]
        total_count = int(base_exec.get("total_hits", len(events)))

        analytics_results: Optional[List[Dict[str, Any]]] = None
        if "|" in plan["generatedCsql"]:
            agg_exec = csql_engine.execute(
                plan["generatedCsql"],
                org_id=target_org,
                time_range=plan["timeLabel"],
                start_time_epoch=plan["startEpoch"],
                max_scan=2000,
            )
            analytics_results = agg_exec.get("results") or []

        execution_time_ms = round((time.perf_counter() - start_time) * 1000, 2)
        grounding_ids = [ev.get("id") or ev.get("event_id") for ev in events if ev.get("id") or ev.get("event_id")]

        results = [
            {
                "id": ev.get("id") or ev.get("event_id"),
                "type": "EVIDENCE",
                "title": f"{ev.get('eventType') or ev.get('rule') or 'Security Event'} on {ev.get('host', 'Unknown')}",
                "subtitle": f"{ev.get('source', '')} | User: {ev.get('user', 'N/A')} | Src: {ev.get('src_ip') or ev.get('sourceIp', 'N/A')} | Time: {ev.get('timestamp', '')}",
                "severity": ev.get("severity", "info"),
                "linkUrl": f"/logs?query={ev.get('id') or ev.get('event_id')}",
                "rawEvent": ev,
            }
            for ev in events
        ]

        return {
            "query": query,
            "generatedCsql": plan["generatedCsql"],
            "generated_csql": plan["generatedCsql"],
            "csqlValid": plan["csqlValid"],
            "assumptions": plan.get("assumptions", []),
            "ast": plan.get("ast"),
            "explanation": plan["explanation"],
            "answer": plan["explanation"],
            "interpretedIntent": plan["interpretedIntent"],
            "interpreted_intent": plan["interpretedIntent"],
            "extractedEntities": plan["entities"],
            "query_plan": {
                "filters": plan["filters"],
                "generatedCsql": plan["generatedCsql"],
                "orgId": target_org,
            },
            "compiledDsl": base_exec.get("compiled_dsl"),
            "indexer_connected": base_exec.get("indexer_connected", False),
            "indexer_error": base_exec.get("indexer_error"),
            "facets": base_exec.get("field_facets") or base_exec.get("facets") or {},
            "histogram": base_exec.get("timeline") or base_exec.get("histogram") or [],
            "evidenceGroundingIds": grounding_ids,
            "matching_events": events,
            "aggregatedResults": analytics_results,
            "results": results,
            "totalCount": total_count,
            "records_examined": base_exec.get("explain", {}).get("recordsExamined", len(events)) if base_exec.get("explain") else len(events),
            "executionTimeMs": execution_time_ms,
            "execution_time_ms": execution_time_ms,
        }


nl_search_engine = NaturalLanguageSearchEngine()
