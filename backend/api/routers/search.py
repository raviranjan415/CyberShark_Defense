"""
CyberShark Defense — Search, Threat Hunting Queries & Hunting Bookmarks Router
"""

import csv
import datetime
import io
import json
import uuid
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, get_current_user, require_permission, verify_tenant_access
from backend.database.models import (
    AlertModel,
    HuntingBookmarkModel,
    IncidentModel,
    SavedSearchModel,
    SearchHistoryModel,
    UserModel,
)
from backend.database.session import get_db
from backend.engine.audit_logger import log_audit_event
from backend.engine.csql_engine import (
    ACTIVE_CANCELLED_QUERIES,
    GRAMMAR_VERSION,
    csql_engine,
)
from backend.engine.event_store import event_store
from backend.engine.nl_search import NaturalLanguageSearchEngine

router = APIRouter(prefix="/search", tags=["Search & Reporting"])
nl_engine = NaturalLanguageSearchEngine()
CANCELLED_QUERIES = ACTIVE_CANCELLED_QUERIES

# 16 real, runnable MITRE ATT&CK CSQL Threat Hunting Hypotheses
THREAT_HUNT_CATALOG: List[Dict[str, str]] = [
    {"id": "HUNT-01", "title": "Obfuscated PowerShell Execution", "tactic": "Execution", "techniqueId": "T1059.001", "technique": "T1059.001 - PowerShell", "description": "Detect encoded or cradle-based PowerShell execution across endpoints.", "csql": 'search process_name contains "powershell" AND (process_cmd contains "-enc" OR process_cmd contains "EncodedCommand" OR process_cmd contains "DownloadString") | sort -timestamp | head 50'},
    {"id": "HUNT-02", "title": "Brute Force Auth Failures Followed by Success", "tactic": "Credential Access", "techniqueId": "T1110.001", "technique": "T1110.001 - Password Guessing", "description": "Identify users/IPs with repeated failed logons.", "csql": 'search outcome="failure" AND category="authentication" | stats count, dc(host) as hosts by user, src_ip | where count >= 3 | sort -count'},
    {"id": "HUNT-03", "title": "New Local Administrator Account Creation (4720)", "tactic": "Persistence", "techniqueId": "T1136.001", "technique": "T1136.001 - Create Local Account", "description": "Detect local user account provisioning on endpoints.", "csql": 'search eventId=4720 OR action="user_create" | sort -timestamp | head 50'},
    {"id": "HUNT-04", "title": "Windows Scheduled Task Persistence (4698)", "tactic": "Persistence", "techniqueId": "T1053.005", "technique": "T1053.005 - Scheduled Task", "description": "Locate newly registered scheduled tasks.", "csql": 'search eventId=4698 OR action="scheduled_task_create" | sort -timestamp'},
    {"id": "HUNT-05", "title": "New Windows Service Installation (7045/4697)", "tactic": "Persistence", "techniqueId": "T1543.003", "technique": "T1543.003 - Windows Service", "description": "Hunt suspicious services installed outside standard maintenance windows.", "csql": 'search eventId=7045 OR eventId=4697 OR action="service_install" | sort -timestamp'},
    {"id": "HUNT-06", "title": "Explicit Credential Lateral Logon (4648)", "tactic": "Lateral Movement", "techniqueId": "T1078", "technique": "T1078 - Valid Accounts", "description": "Track runas and lateral pass-the-credential logons.", "csql": 'search eventId=4648 OR action="explicit_logon" | stats count by host, user, src_ip | sort -count'},
    {"id": "HUNT-07", "title": "Linux Sudo & Root Shell Escalation", "tactic": "Privilege Escalation", "techniqueId": "T1548.003", "technique": "T1548.003 - Sudo and Sudo Caching", "description": "Audit unexpected sudo executions and interactive shells.", "csql": 'search process_name="sudo" OR action="sudo_exec" | sort -timestamp | head 50'},
    {"id": "HUNT-08", "title": "Rare External Destination IPs", "tactic": "Command and Control", "techniqueId": "T1071", "technique": "T1071 - Application Layer Protocol", "description": "Find infrequent outbound IP destinations across endpoints.", "csql": 'search exists(dst_ip) | rare 15 dst_ip'},
    {"id": "HUNT-09", "title": "Windows Event / Audit Log Clearing (1102/104)", "tactic": "Defense Evasion", "techniqueId": "T1070.001", "technique": "T1070.001 - Clear Windows Event Logs", "description": "Detect deliberate erasure of forensic Security or System logs.", "csql": 'search eventId=1102 OR eventId=104 OR action="audit_log_clear" | sort -timestamp'},
    {"id": "HUNT-10", "title": "LSASS Credential Access (Sysmon Event 10)", "tactic": "Credential Access", "techniqueId": "T1003.001", "technique": "T1003.001 - LSASS Memory", "description": "Detect processes requesting memory handle access to lsass.exe.", "csql": 'search (eventId=10 OR action="process_access") AND raw_event contains "lsass.exe" | sort -timestamp'},
    {"id": "HUNT-11", "title": "Suspicious LOLBin Transfers (Certutil / Bitsadmin / Mshta)", "tactic": "Ingress Tool Transfer", "techniqueId": "T1105", "technique": "T1105 - Ingress Tool Transfer", "description": "Identify native OS utilities used to stage payloads.", "csql": 'search process_name contains "certutil" OR process_name contains "bitsadmin" OR process_name contains "mshta" | sort -timestamp'},
    {"id": "HUNT-12", "title": "Shadow Copy / Recovery Inhibition (vssadmin/bcdedit)", "tactic": "Impact", "techniqueId": "T1490", "technique": "T1490 - Inhibit System Recovery", "description": "Detect ransomware pre-encryption shadow copy deletion.", "csql": 'search raw_event contains "vssadmin" OR raw_event contains "bcdedit" | sort -timestamp'},
    {"id": "HUNT-13", "title": "Watchlist IOC Hits Across All Streams", "tactic": "Threat Intelligence", "techniqueId": "T1595", "technique": "T1595 - Active Scanning / IOC", "description": "Review all ingested events tagged by active organization Watchlists.", "csql": 'search exists(watchlist_hits) | stats count, values(watchlist_hits) as hits by host, src_ip, user | sort -count'},
    {"id": "HUNT-14", "title": "Special Privilege Logon Audit (4672)", "tactic": "Privilege Escalation", "techniqueId": "T1068", "technique": "T1068 - Exploitation / Priv Assignment", "description": "Track interactive accounts assigned administrative rights.", "csql": 'search eventId=4672 AND user != "SYSTEM" | top 20 user'},
    {"id": "HUNT-15", "title": "DNS Query Triage & Tunneling Check", "tactic": "Command and Control", "techniqueId": "T1071.004", "technique": "T1071.004 - DNS", "description": "Inspect DNS telemetry and high-frequency resolving hosts.", "csql": 'search category="dns" OR eventId=22 | top 20 host'},
    {"id": "HUNT-16", "title": "Web Access 4xx/5xx Spike Analysis", "tactic": "Initial Access", "techniqueId": "T1190", "technique": "T1190 - Exploit Public-Facing App", "description": "Detect scanning, path traversal, or brute-forcing on web servers.", "csql": 'search category="web" AND outcome="failure" | stats count by src_ip | sort -count | head 20'},
    {"id": "HUNT-17", "title": "File Integrity Monitoring Critical Binary & Config Tamper", "tactic": "Defense Evasion", "techniqueId": "T1565.001", "technique": "T1565.001 - Stored Data Manipulation", "description": "Hunt critical file integrity modifications detected across monitored system paths.", "csql": 'search exists(file) | sort -timestamp | head 50'},
]


@router.get("/fields")
def get_search_fields(current_user: UserModel = Depends(require_permission("SEARCH"))):
    """Returns canonical unified CSQL schema fields, operators, commands, and query templates."""
    return {
        "fields": [
            {"name": "host", "type": "keyword", "description": "Endpoint hostname (agent.name / host)"},
            {"name": "host_ip", "type": "ip", "description": "Endpoint IP address (agent.ip / host_ip)"},
            {"name": "agent_id", "type": "keyword", "description": "Endpoint forwarder/agent identifier"},
            {"name": "user", "type": "keyword", "description": "Target or source username"},
            {"name": "src_ip", "type": "ip", "description": "Source IPv4/IPv6 address (data.srcip / src_ip)"},
            {"name": "dst_ip", "type": "ip", "description": "Destination IPv4/IPv6 address (data.dstip / dst_ip)"},
            {"name": "severity", "type": "keyword", "values": ["critical", "high", "medium", "low", "info"], "description": "Unified severity mapped bidirectionally to rule.level"},
            {"name": "rule_id", "type": "keyword", "description": "Detection rule identifier"},
            {"name": "rule", "type": "text", "description": "Detection rule description / name"},
            {"name": "mitre", "type": "keyword", "description": "MITRE ATT&CK technique ID (e.g., T1059.001)"},
            {"name": "tactic", "type": "keyword", "description": "MITRE ATT&CK tactic name"},
            {"name": "process", "type": "keyword", "description": "Executed process binary / image"},
            {"name": "file", "type": "keyword", "description": "Monitored file path (FIM syscheck.path / file_path)"},
            {"name": "message", "type": "text", "description": "Normalized log message / full_log / rule description"},
            {"name": "batch_id", "type": "keyword", "description": "Interactive upload batch identifier (upload_batch_id)"},
            {"name": "source_type", "type": "keyword", "description": "Source type (WINDOWS_EVENT, LINUX_AUTH, UPLOADED_FILE, etc.)"},
            {"name": "category", "type": "keyword", "description": "OCSF/CIM category (authentication, process, network, dns, web)"},
            {"name": "action", "type": "keyword", "description": "Normalized action (logon, process_create, block, etc.)"},
            {"name": "outcome", "type": "keyword", "description": "Event outcome (success, failure)"},
            {"name": "raw_event", "type": "text", "description": "Original unstructured raw log payload"},
        ],
        "operators": ["=", "!=", "IN", "contains", "regex", "cidrmatch", "exists", "missing", ">", "<", ">=", "<=", "AND", "OR", "NOT"],
        "commands": [
            "search", "where", "stats", "timechart", "top", "rare",
            "eval", "sort", "head", "tail", "dedup", "rename", "fields", "table", "lookup",
        ],
        "templates": [
            'search severity="critical" | sort -timestamp | head 50',
            'search outcome="failure" | stats count, dc(user) as unique_users by src_ip | sort -count',
            'search * | timechart span=5m count by severity',
            'search exists(file) | top 10 host',
            'search * | top 10 src_ip',
        ],
    }


@router.get("/hunts")
def get_threat_hunts(current_user: UserModel = Depends(require_permission("SEARCH"))):
    """Returns 17 runnable MITRE ATT&CK CSQL hunting hypotheses."""
    return {"hunts": THREAT_HUNT_CATALOG, "total": len(THREAT_HUNT_CATALOG)}


class HuntRunRequest(BaseModel):
    timeRange: str = "Last 24 Hours"
    startTime: Optional[str] = None
    endTime: Optional[str] = None


@router.post("/hunts/{hunt_id}/run")
def run_threat_hunt(
    hunt_id: str,
    req: Optional[HuntRunRequest] = Body(default=None),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("SEARCH")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Execute a MITRE ATT&CK CSQL hunting hypothesis live against unified indices/store."""
    hunt = next((h for h in THREAT_HUNT_CATALOG if h["id"].lower() == hunt_id.strip().lower()), None)
    if not hunt:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Threat hunt '{hunt_id}' not found")

    time_range = req.timeRange if req else "Last 24 Hours"
    start_ep = None
    end_ep = None
    if req and req.startTime:
        try:
            start_ep = datetime.datetime.fromisoformat(req.startTime.replace("Z", "+00:00")).timestamp()
        except Exception:
            pass
    if req and req.endTime:
        try:
            end_ep = datetime.datetime.fromisoformat(req.endTime.replace("Z", "+00:00")).timestamp()
        except Exception:
            pass

    exec_res = csql_engine.execute(
        hunt["csql"],
        org_id=tenant_id,
        time_range=time_range,
        start_time_epoch=start_ep,
        end_time_epoch=end_ep,
    )
    if not exec_res.get("success"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=exec_res.get("error", "Hunt query error"))

    try:
        db.add(SearchHistoryModel(
            id=f"SH-{uuid.uuid4().hex[:8].upper()}",
            org_id=tenant_id,
            user_id=current_user.id,
            mode="HUNT",
            query=hunt["csql"],
            result_count=exec_res["count"],
            execution_time_ms=exec_res["took_ms"],
        ))
        db.commit()
        log_audit_event(
            db,
            actor=current_user.name or current_user.email,
            actor_role=current_user.role,
            action="THREAT_HUNT_EXECUTED",
            entity_type="THREAT_HUNT",
            entity_id=hunt["id"],
            org_id=tenant_id,
            metadata={"title": hunt["title"], "resultsCount": exec_res["count"], "techniqueId": hunt.get("techniqueId")},
        )
    except Exception:
        db.rollback()

    return {
        "hunt": hunt,
        "success": True,
        "query": hunt["csql"],
        "count": exec_res["count"],
        "total": exec_res["total"],
        "total_hits": exec_res.get("total_hits", exec_res["total"]),
        "took_ms": exec_res["took_ms"],
        "results": exec_res["results"],
        "histogram": exec_res["histogram"],
        "timeline": exec_res.get("timeline", exec_res["histogram"]),
        "facets": exec_res["facets"],
        "field_facets": exec_res.get("field_facets", exec_res["facets"]),
        "compiled_dsl": exec_res.get("compiled_dsl"),
        "indexer_connected": exec_res.get("indexer_connected", False),
        "indexer_error": exec_res.get("indexer_error"),
        "explain": exec_res.get("explain"),
    }


@router.get("/autocomplete")
def autocomplete_search(
    prefix: str = Query(default=""),
    field: Optional[str] = Query(default=None),
    current_user: UserModel = Depends(require_permission("SEARCH")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Context-aware CSQL v2 autocomplete for fields, operators, functions, and indexed tenant values."""
    p = (prefix or "").strip().lower()
    if field:
        fld = field.strip().lower()
        idx_map = {
            "host": "host",
            "host.name": "host",
            "user": "user",
            "user.name": "user",
            "src_ip": "source_ip",
            "source.ip": "source_ip",
            "dst_ip": "destination_ip",
            "destination.ip": "destination_ip",
            "severity": "severity",
            "event_type": "event_type",
            "event.category": "source_type",
        }
        values: List[str] = []
        if fld in ("severity",):
            values = ["critical", "high", "medium", "low", "info"]
        elif fld in ("outcome", "event.outcome"):
            values = ["success", "failure"]
        elif fld in ("category", "event.category"):
            values = ["authentication", "process", "network", "dns", "web", "iam", "persistence", "defense_evasion"]
        elif fld in idx_map:
            with event_store.lock:
                raw_keys = list(event_store._indexes.get(idx_map[fld], {}).keys())
            values = sorted({str(k) for k in raw_keys if k and (not p or p in str(k).lower())})[:25]
        return {"field": field, "suggestions": values, "grammarVersion": GRAMMAR_VERSION}

    canonical_fields = [
        "host", "host.name", "user", "user.name", "severity", "category", "event.category",
        "outcome", "event.outcome", "src_ip", "source.ip", "dst_ip", "destination.ip",
        "process", "process.name", "file", "file.path", "rule_id", "rule", "mitre", "tactic", "batch_id",
    ]
    commands = ["FROM events WHERE", "search", "where", "stats", "timechart", "top", "rare", "sort", "head", "tail", "dedup", "eval", "rename", "fields"]
    operators = ["=", "!=", "IN", "contains", "regex", "cidrmatch", "exists", "missing", "AND", "OR", "NOT", "GROUP BY", "COUNT()"]
    matched_fields = [f for f in canonical_fields if not p or p in f.lower()]
    matched_cmds = [c for c in commands if not p or p in c.lower()]
    matched_ops = [o for o in operators if not p or p in o.lower()]
    return {
        "grammarVersion": GRAMMAR_VERSION,
        "fields": matched_fields,
        "commands": matched_cmds,
        "operators": matched_ops,
        "suggestions": (
            [{"label": x, "kind": "field"} for x in matched_fields[:8]]
            + [{"label": x, "kind": "command"} for x in matched_cmds[:4]]
            + [{"label": x, "kind": "operator"} for x in matched_ops[:4]]
        ),
    }


class CancelQueryRequest(BaseModel):
    queryId: Optional[str] = None


@router.post("/cancel")
def cancel_search(
    queryId: Optional[str] = Query(default=None, description="Client-assigned query execution ID"),
    req: Optional[CancelQueryRequest] = None,
    current_user: UserModel = Depends(require_permission("SEARCH")),
):
    qid = (queryId or (req.queryId if req else None) or "").strip()
    if not qid:
        raise HTTPException(status_code=422, detail="queryId is required")
    CANCELLED_QUERIES.add(qid)
    ACTIVE_CANCELLED_QUERIES.add(qid)
    return {"cancelled": True, "queryId": qid}


class SearchQueryRequest(BaseModel):
    mode: str = "CSQL"
    query: str = "*"
    timeRange: str = "Last 24 Hours"
    startTime: Optional[str] = None
    endTime: Optional[str] = None
    filters: Optional[Dict[str, Any]] = None
    groupBy: Optional[str] = None
    aggFunction: str = "count"
    aggField: Optional[str] = None
    sortBy: Optional[str] = None
    limit: Optional[int] = None
    cursor: Optional[str] = None
    pageSize: Optional[int] = None
    queryId: Optional[str] = None


class SavedSearchCreateRequest(BaseModel):
    title: str
    description: Optional[str] = ""
    mode: str = "CSQL"
    query: str
    timeRange: str = "Last 24 Hours"
    scheduleCron: Optional[str] = None
    alertOnMatch: bool = False


class BookmarkCreateRequest(BaseModel):
    title: str
    huntId: Optional[str] = None
    query: Optional[str] = ""
    eventIds: List[str] = []
    notes: Optional[str] = ""
    severity: str = "high"


class PromoteBookmarkRequest(BaseModel):
    incidentId: Optional[str] = None
    title: Optional[str] = None
    severity: Optional[str] = "HIGH"


@router.get("")
@router.get("/query")
def execute_search_get(
    q: Optional[str] = Query(default=None, description="CSQL or keyword query"),
    query: Optional[str] = Query(default=None, description="Alias for q"),
    batch_id: Optional[str] = Query(default=None, description="Filter by uploaded batch_id"),
    mode: str = Query(default="CSQL"),
    timeRange: str = Query(default="Last 24 Hours"),
    startTime: Optional[str] = Query(default=None),
    endTime: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    raw_q = (q or query or "").strip()
    if batch_id and f"batch_id" not in raw_q.lower() and "upload_batch_id" not in raw_q.lower():
        batch_clause = f'batch_id="{batch_id.strip()}"'
        raw_q = f"search {batch_clause}" if not raw_q else f"{raw_q} AND {batch_clause}"
    if not raw_q:
        raw_q = "search *"
    elif mode.upper() == "CSQL" and not csql_engine.parse(raw_q).get("valid"):
        safe_kw = raw_q.replace('"', "")
        raw_q = f'search message contains "{safe_kw}" OR raw_event contains "{safe_kw}"'

    return execute_search(
        SearchQueryRequest(
            mode=mode,
            query=raw_q,
            timeRange=timeRange,
            startTime=startTime,
            endTime=endTime,
        ),
        db=db,
        current_user=current_user,
        tenant_id=tenant_id,
    )


@router.post("/translate")
@router.post("/preview-plan")
def translate_search_to_plan(
    req: SearchQueryRequest,
    current_user: UserModel = Depends(require_permission("SEARCH")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Compile CSQL, Visual Builder, or Natural Language into one identical validated internal query plan."""
    mode = req.mode.upper()
    if mode in ("NATURAL_LANGUAGE", "NL", "NATURAL"):
        plan = nl_engine.translate_to_csql(req.query, org_id=tenant_id)
        parsed = csql_engine.parse(plan["generatedCsql"])
        return {
            "mode": "NATURAL_LANGUAGE",
            "grammarVersion": GRAMMAR_VERSION,
            "generatedCsql": plan["generatedCsql"],
            "canonicalCsql": parsed.get("canonicalCsql", plan["generatedCsql"]),
            "valid": bool(parsed.get("valid")),
            "assumptions": plan.get("assumptions", []),
            "explanation": plan.get("explanation"),
            "ast": parsed,
        }
    if mode in ("VISUAL", "BUILDER"):
        csql_str = csql_engine.compile_visual_filters(
            req.filters,
            group_by=req.groupBy,
            agg_function=req.aggFunction,
            agg_field=req.aggField,
            sort_by=req.sortBy,
            limit=req.limit,
            extra_query=req.query if (req.query and req.query != "*") else None,
        )
        parsed = csql_engine.parse(csql_str)
        return {
            "mode": "VISUAL",
            "grammarVersion": GRAMMAR_VERSION,
            "generatedCsql": csql_str,
            "canonicalCsql": parsed.get("canonicalCsql", csql_str),
            "valid": bool(parsed.get("valid")),
            "assumptions": [f"Compiled visual predicates for org_id='{tenant_id}'"],
            "ast": parsed,
        }
    parsed = csql_engine.parse(req.query)
    return {
        "mode": "CSQL",
        "grammarVersion": GRAMMAR_VERSION,
        "generatedCsql": req.query,
        "canonicalCsql": parsed.get("canonicalCsql", req.query),
        "valid": bool(parsed.get("valid")),
        "error": parsed.get("error"),
        "assumptions": [f"Direct CSQL/FROM query compiled for org_id='{tenant_id}'"],
        "ast": parsed,
    }


@router.post("")
@router.post("/query")
@router.post("/execute")
def execute_search(
    req: SearchQueryRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    mode = req.mode.upper()
    start_ep = None
    end_ep = None
    if req.startTime:
        try:
            start_ep = datetime.datetime.fromisoformat(req.startTime.replace("Z", "+00:00")).timestamp()
        except Exception:
            pass
    if req.endTime:
        try:
            end_ep = datetime.datetime.fromisoformat(req.endTime.replace("Z", "+00:00")).timestamp()
        except Exception:
            pass

    if mode in ("NATURAL_LANGUAGE", "NL", "NATURAL"):
        try:
            res = nl_engine.parse_and_execute(req.query, org_id=tenant_id)
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=f"Search backend error: {exc}")
        matching = res.get("matching_events") or [r.get("rawEvent", r) for r in res.get("results", [])]
        filtered_events = [
            e for e in matching
            if e.get("orgId", "ORG-CYBERSHARK") == tenant_id or e.get("org_id", "ORG-CYBERSHARK") == tenant_id
        ]
        return {
            "success": True,
            "grammarVersion": GRAMMAR_VERSION,
            "mode": "NATURAL_LANGUAGE",
            "query": req.query,
            "generatedCsql": res.get("generatedCsql"),
            "csqlValid": res.get("csqlValid", True),
            "assumptions": res.get("assumptions", []),
            "explanation": res.get("explanation"),
            "count": len(filtered_events),
            "total": len(filtered_events),
            "total_hits": res.get("totalCount", len(filtered_events)),
            "took_ms": res.get("execution_time_ms", 5.0),
            "results": filtered_events,
            "normalizedEvents": filtered_events,
            "aggregatedResults": res.get("aggregatedResults"),
            "histogram": res.get("histogram", []),
            "timeline": res.get("histogram", []),
            "facets": res.get("facets", {}),
            "field_facets": res.get("facets", {}),
            "compiled_dsl": res.get("compiledDsl"),
            "indexer_connected": res.get("indexer_connected", False),
            "indexer_error": res.get("indexer_error"),
            "ast": res.get("ast"),
            "explain": {
                "originalQuery": req.query,
                "generatedCsql": res.get("generatedCsql"),
                "compiledDsl": res.get("compiledDsl"),
                "interpretedIntent": res.get("interpreted_intent", "Natural Language Investigation"),
                "generatedQueryPlan": res.get("ast") or res.get("query_plan", {}),
                "dataSourcesSearched": ["cybershark-logs-*", "cybershark-uploads-*", "CyberShark Engine Alerts"],
                "timeRange": {"label": req.timeRange},
                "filtersApplied": res.get("query_plan", {}).get("filters", {}),
                "recordsExamined": res.get("records_examined", len(filtered_events)),
                "resultsReturned": len(filtered_events),
                "executionTimeMs": res.get("execution_time_ms", 5.0),
                "permissionRestrictions": f"Enforced multi-tenant isolation for Organization: {tenant_id}",
            },
            "evidence": res.get("evidence", []),
            "summary": res.get("explanation") or res.get("answer", ""),
        }

    elif mode in ("VISUAL", "BUILDER"):
        csql_str = csql_engine.compile_visual_filters(
            req.filters,
            group_by=req.groupBy,
            agg_function=req.aggFunction,
            agg_field=req.aggField,
            sort_by=req.sortBy,
            limit=req.limit,
            extra_query=req.query if (req.query and req.query != "*") else None,
        )
        exec_res = csql_engine.execute(
            csql_str, org_id=tenant_id, time_range=req.timeRange,
            start_time_epoch=start_ep, end_time_epoch=end_ep,
            cursor=req.cursor, page_size=req.pageSize, query_id=req.queryId,
        )
        if not exec_res["success"]:
            status_code = 499 if exec_res.get("cancelled") else (408 if exec_res.get("timedOut") else 400)
            raise HTTPException(status_code=status_code, detail=exec_res.get("error", "Visual query error"))
        return {
            "success": exec_res["success"],
            "grammarVersion": GRAMMAR_VERSION,
            "mode": "VISUAL",
            "query": csql_str,
            "canonicalCsql": exec_res.get("canonicalCsql", csql_str),
            "count": exec_res["count"],
            "total": exec_res["total"],
            "total_hits": exec_res.get("total_hits", exec_res["total"]),
            "cursor": exec_res.get("cursor"),
            "nextCursor": exec_res.get("nextCursor"),
            "hasMore": exec_res.get("hasMore", False),
            "took_ms": exec_res["took_ms"],
            "results": exec_res["results"],
            "normalizedEvents": exec_res["results"],
            "histogram": exec_res["histogram"],
            "timeline": exec_res.get("timeline", exec_res["histogram"]),
            "facets": exec_res["facets"],
            "field_facets": exec_res.get("field_facets", exec_res["facets"]),
            "compiled_dsl": exec_res.get("compiled_dsl"),
            "indexer_connected": exec_res.get("indexer_connected", False),
            "indexer_error": exec_res.get("indexer_error"),
            "explain": exec_res.get("explain"),
            "ast": exec_res.get("ast"),
        }

    else:
        exec_res = csql_engine.execute(
            req.query, org_id=tenant_id, time_range=req.timeRange,
            start_time_epoch=start_ep, end_time_epoch=end_ep,
            cursor=req.cursor, page_size=req.pageSize, query_id=req.queryId,
        )
        if not exec_res["success"]:
            status_code = 499 if exec_res.get("cancelled") else (408 if exec_res.get("timedOut") else 400)
            raise HTTPException(status_code=status_code, detail=exec_res.get("error", "CSQL syntax error"))
        try:
            db.add(SearchHistoryModel(
                id=f"SH-{uuid.uuid4().hex[:8].upper()}",
                org_id=tenant_id,
                user_id=current_user.id,
                mode="CSQL",
                query=req.query,
                result_count=exec_res["count"],
                execution_time_ms=exec_res["took_ms"],
            ))
            log_audit_event(
                db,
                actor=current_user.name or current_user.email,
                actor_role=current_user.role,
                action="CSQL_SEARCH_EXECUTED",
                entity_type="SEARCH",
                entity_id=tenant_id,
                org_id=tenant_id,
                metadata={"query": req.query[:240], "resultsCount": exec_res["count"], "tookMs": exec_res["took_ms"]},
            )
        except Exception:
            db.rollback()
        return {
            "success": True,
            "grammarVersion": GRAMMAR_VERSION,
            "mode": "CSQL",
            "query": req.query,
            "canonicalCsql": exec_res.get("canonicalCsql", req.query),
            "count": exec_res["count"],
            "total": exec_res["total"],
            "total_hits": exec_res.get("total_hits", exec_res["total"]),
            "cursor": exec_res.get("cursor"),
            "nextCursor": exec_res.get("nextCursor"),
            "hasMore": exec_res.get("hasMore", False),
            "took_ms": exec_res["took_ms"],
            "results": exec_res["results"],
            "normalizedEvents": exec_res["results"],
            "histogram": exec_res["histogram"],
            "timeline": exec_res.get("timeline", exec_res["histogram"]),
            "facets": exec_res["facets"],
            "field_facets": exec_res.get("field_facets", exec_res["facets"]),
            "compiled_dsl": exec_res.get("compiled_dsl"),
            "indexer_connected": exec_res.get("indexer_connected", False),
            "indexer_error": exec_res.get("indexer_error"),
            "explain": exec_res.get("explain"),
            "ast": exec_res.get("ast"),
        }


@router.get("/history")
def get_search_history(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("SEARCH")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rows = db.query(SearchHistoryModel).filter(
        SearchHistoryModel.org_id == tenant_id,
        SearchHistoryModel.user_id == current_user.id,
    ).order_by(SearchHistoryModel.executed_at.desc()).limit(limit).all()
    return [r.to_dict() for r in rows]


@router.get("/bookmarks")
def list_hunting_bookmarks(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("SEARCH")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rows = db.query(HuntingBookmarkModel).filter(
        HuntingBookmarkModel.org_id == tenant_id
    ).order_by(HuntingBookmarkModel.created_at.desc()).all()
    return [r.to_dict() for r in rows]


@router.post("/bookmarks")
def create_hunting_bookmark(
    req: BookmarkCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("SEARCH")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    bm_id = f"BM-{uuid.uuid4().hex[:8].upper()}"
    bm = HuntingBookmarkModel(
        id=bm_id,
        org_id=tenant_id,
        user_id=current_user.id,
        hunt_id=req.huntId,
        title=req.title.strip(),
        query=req.query or "",
        event_ids_json=json.dumps(req.eventIds or []),
        notes=req.notes or "",
        severity=req.severity.lower(),
    )
    db.add(bm)
    db.commit()
    db.refresh(bm)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="HUNT_BOOKMARK_CREATED",
        entity_type="HUNT_BOOKMARK",
        entity_id=bm_id,
        org_id=tenant_id,
        metadata={"eventCount": len(req.eventIds or [])},
    )
    return bm.to_dict()


@router.post("/bookmarks/{bookmark_id}/promote")
@router.post("/bookmarks/{bookmark_id}/promote-incident")
def promote_bookmark_to_incident(
    bookmark_id: str,
    req: Optional[PromoteBookmarkRequest] = Body(default=None),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    bm = db.query(HuntingBookmarkModel).filter(HuntingBookmarkModel.id == bookmark_id).first()
    if not bm:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Bookmark not found")
    verify_tenant_access(bm.org_id, tenant_id)

    bm_event_ids = json.loads(bm.event_ids_json or "[]")
    now = datetime.datetime.now(datetime.timezone.utc)

    if req and req.incidentId:
        inc = db.query(IncidentModel).filter(IncidentModel.id == req.incidentId).first()
        if not inc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target incident not found")
        verify_tenant_access(inc.org_id, tenant_id)
        existing_ev = json.loads(inc.evidence_ids or "[]")
        for eid in bm_event_ids:
            if eid not in existing_ev:
                existing_ev.append(eid)
        inc.evidence_ids = json.dumps(existing_ev)
        timeline = json.loads(inc.timeline or "[]")
        timeline.append({
            "timestamp": now.isoformat(),
            "event": f"Promoted Hunting Bookmark {bookmark_id} ({len(bm_event_ids)} event(s))",
            "actor": current_user.name or current_user.email,
        })
        inc.timeline = json.dumps(timeline)
        inc.updated_at = now
        bm.promoted_incident_id = inc.id
        db.commit()
        db.refresh(inc)
        log_audit_event(
            db,
            actor=current_user.name or current_user.email,
            actor_role=current_user.role,
            action="HUNT_BOOKMARK_PROMOTED",
            entity_type="INCIDENT",
            entity_id=inc.id,
            org_id=tenant_id,
            metadata={"bookmarkId": bookmark_id, "eventIds": bm_event_ids},
        )
        return {"promoted": True, "incident": inc.to_dict(), "bookmark": bm.to_dict()}

    inc_id = f"INC-{uuid.uuid4().hex[:6].upper()}"
    sev_upper = ((req.severity if req else None) or bm.severity or "HIGH").upper()
    inc = IncidentModel(
        id=inc_id,
        org_id=tenant_id,
        title=(req.title if req else None) or f"Hunting Promotion: {bm.title}",
        severity=sev_upper,
        priority="P1" if sev_upper == "CRITICAL" else "P2",
        status="NEW",
        lifecycle_phase="TRIAGE",
        assigned_analyst=current_user.name or current_user.email,
        evidence_ids=json.dumps(bm_event_ids),
        summary=f"Created from Threat Hunting Bookmark '{bm.title}'. Query: {bm.query}",
        timeline=json.dumps([{
            "timestamp": now.isoformat(),
            "event": f"Promoted from Hunting Bookmark {bookmark_id}",
            "actor": current_user.name or current_user.email,
        }]),
        sla_due_at=now + datetime.timedelta(minutes=30 if sev_upper == "CRITICAL" else 60),
        sla_minutes=30 if sev_upper == "CRITICAL" else 60,
        created_at=now,
    )
    db.add(inc)
    bm.promoted_incident_id = inc_id
    db.commit()
    db.refresh(inc)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="HUNT_BOOKMARK_PROMOTED",
        entity_type="INCIDENT",
        entity_id=inc_id,
        org_id=tenant_id,
        metadata={"bookmarkId": bookmark_id, "eventIds": bm_event_ids},
    )
    return {"promoted": True, "incident": inc.to_dict(), "bookmark": bm.to_dict()}


@router.delete("/bookmarks/{bookmark_id}")
def delete_hunting_bookmark(
    bookmark_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("SEARCH")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    bm = db.query(HuntingBookmarkModel).filter(HuntingBookmarkModel.id == bookmark_id).first()
    if not bm:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Bookmark not found")
    verify_tenant_access(bm.org_id, tenant_id)
    db.delete(bm)
    db.commit()
    return {"deleted": True, "bookmarkId": bookmark_id}


@router.post("/run-scheduled")
def run_scheduled_searches(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    scheduled = db.query(SavedSearchModel).filter(
        SavedSearchModel.org_id == tenant_id,
        SavedSearchModel.alert_on_match == True,
    ).all()
    triggered_alerts = []
    for s in scheduled:
        exec_res = csql_engine.execute(s.query, org_id=tenant_id, time_range=s.time_range or "Last 24 Hours")
        if exec_res.get("success") and exec_res.get("count", 0) > 0:
            ev_ids = [r.get("id") for r in exec_res["results"][:10] if r.get("id")]
            alert_id = f"ALT-SCH-{uuid.uuid4().hex[:6].upper()}"
            db.add(AlertModel(
                id=alert_id,
                org_id=tenant_id,
                title=f"Scheduled Search Alert: {s.title}",
                severity="high",
                category="Scheduled Search",
                source="CSQL Scheduler",
                asset_hostname=exec_res["results"][0].get("host", "multiple"),
                mitre_tactic="Discovery",
                mitre_technique="System Information Discovery",
                technique_id="T1082",
                status="OPEN",
                confidence_score=90.0,
                evidence_ids=json.dumps(ev_ids),
                description=f"Scheduled query '{s.query}' matched {exec_res['count']} event(s).",
            ))
            triggered_alerts.append(alert_id)
    if triggered_alerts:
        db.commit()
    return {"evaluatedCount": len(scheduled), "alertsTriggered": triggered_alerts}


@router.post("/explain")
def explain_search(
    req: SearchQueryRequest,
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    exec_res = csql_engine.execute(req.query, org_id=tenant_id, time_range=req.timeRange, max_scan=500)
    return exec_res.get("explain")


@router.post("/validate")
def validate_search(req: SearchQueryRequest):
    ast = csql_engine.parse(req.query)
    return {
        "valid": ast["valid"],
        "error": ast.get("error"),
        "stagesCount": len(ast.get("stages", [])),
    }


@router.get("/saved")
def get_saved_searches(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    searches = db.query(SavedSearchModel).filter(SavedSearchModel.org_id == tenant_id).order_by(SavedSearchModel.created_at.desc()).all()
    return [s.to_dict() for s in searches]


@router.post("/saved")
def create_saved_search(
    req: SavedSearchCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    new_s = SavedSearchModel(
        id=f"SAV-{uuid.uuid4().hex[:8].upper()}",
        org_id=tenant_id,
        user_id=current_user.id,
        title=req.title,
        description=req.description,
        mode=req.mode,
        query=req.query,
        time_range=req.timeRange,
        schedule_cron=req.scheduleCron,
        alert_on_match=req.alertOnMatch,
    )
    db.add(new_s)
    db.commit()
    db.refresh(new_s)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="SAVED_SEARCH_CREATED",
        entity_type="SAVED_SEARCH",
        entity_id=new_s.id,
        org_id=tenant_id,
        metadata={"title": req.title, "mode": req.mode},
    )
    return new_s.to_dict()


@router.delete("/saved/{saved_id}")
def delete_saved_search(
    saved_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    row = db.query(SavedSearchModel).filter(SavedSearchModel.id == saved_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Saved search not found")
    verify_tenant_access(row.org_id, tenant_id)
    title = row.title
    db.delete(row)
    db.commit()
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="SAVED_SEARCH_DELETED",
        entity_type="SAVED_SEARCH",
        entity_id=saved_id,
        org_id=tenant_id,
        metadata={"title": title},
    )
    return {"deleted": True, "id": saved_id}


@router.get("/export")
def export_search_results(
    query: str = Query(..., description="CSQL search query"),
    format: str = Query("csv", description="csv or json"),
    timeRange: str = Query("Last 24 Hours"),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXPORT_EVENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    exec_res = csql_engine.execute(query, org_id=tenant_id, time_range=timeRange)
    records = exec_res.get("results", [])

    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="SEARCH_RESULTS_EXPORTED",
        entity_type="SEARCH_EXPORT",
        entity_id=tenant_id,
        org_id=tenant_id,
        metadata={"format": format.lower(), "rowCount": len(records)},
    )

    if format.lower() == "json":
        return Response(
            content=json.dumps(records, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename=cybershark_search_{int(datetime.datetime.now().timestamp())}.json"},
        )

    output = io.StringIO()
    if records:
        keys = sorted({k for r in records[:100] for k in r.keys()})
        writer = csv.DictWriter(output, fieldnames=keys, extrasaction="ignore")
        writer.writeheader()
        for r in records:
            writer.writerow({k: json.dumps(v) if isinstance(v, (dict, list)) else v for k, v in r.items()})
    else:
        output.write("No matching events found\n")

    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=cybershark_search_{int(datetime.datetime.now().timestamp())}.csv"},
    )


@router.get("/handbook.pdf")
def download_csql_pdf_handbook(current_user: UserModel = Depends(require_permission("SEARCH"))):
    from backend.api.routers.analyst_playbooks import render_minimal_pdf
    lines = [
        "Version: CSQL-v2.5 (OpenSearch DSL Compiler + Streaming Analytics)",
        "Supported Commands: search, where, fields, table, stats, top, rare, sort, head, limit, tail, dedup, timechart, eval, rename, lookup",
        "Boolean Operators: AND, OR, NOT, IN (...), CIDR (src_ip=\"10.0.0.0/8\"), exists(field), missing(field)",
        "Comparison Operators: =, ==, !=, >, <, >=, <=, contains, regex",
        "Stats Functions: count, sum(field), avg(field), min(field), max(field), dc(field), values(field)",
        "Examples:",
        '  1. search src_ip="10.0.0.0/8" AND severity IN ("high", "critical") | sort -timestamp | head 50',
        '  2. search outcome="failure" earliest=-1h | stats count, dc(user) as users by src_ip | sort -count',
        '  3. search * | timechart span=5m count by severity',
    ]
    pdf_bytes = render_minimal_pdf("CyberShark Search Language (CSQL) Handbook", lines)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=CyberShark_CSQL_Handbook.pdf"},
    )
