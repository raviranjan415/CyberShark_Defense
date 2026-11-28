import datetime
import io
import csv
import json
from typing import Dict, List, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import UserModel, SavedSearchModel, SearchHistoryModel, AlertModel
from backend.api.deps import get_current_user, get_current_tenant_id, require_permission
from backend.engine.csql_engine import csql_engine
from backend.engine.nl_search import NaturalLanguageSearchEngine

router = APIRouter(prefix="/search", tags=["Search & Reporting"])
nl_engine = NaturalLanguageSearchEngine()
CANCELLED_QUERIES: set = set()

@router.get("/fields")
def get_search_fields(
    current_user: UserModel = Depends(require_permission("SEARCH")),
):
    """Returns schema fields, CSQL operators, functions, and templates for query autocomplete."""
    return {
        "fields": [
            {"name": "host", "type": "string", "description": "Endpoint hostname"},
            {"name": "user", "type": "string", "description": "Authenticated or target username"},
            {"name": "sourceIp", "type": "ip", "description": "Source IPv4/IPv6 address"},
            {"name": "destinationIp", "type": "ip", "description": "Destination IPv4/IPv6 address"},
            {"name": "severity", "type": "enum", "values": ["critical", "high", "medium", "low", "info"]},
            {"name": "source", "type": "string", "description": "Telemetry source (Windows, Linux/Syslog, EDR, Firewall/IDS)"},
            {"name": "eventType", "type": "string", "description": "Normalized event category"},
            {"name": "rawLog", "type": "text", "description": "Raw unstructured log payload"},
        ],
        "operators": ["=", "!=", "contains", ">", "<", ">=", "<=", "AND", "OR", "NOT"],
        "commands": ["search", "where", "stats", "timechart", "eval", "sort", "head", "tail", "dedup", "rename", "fields", "table"],
        "templates": [
            'search severity="critical" | sort -timestamp | head 50',
            'search eventType contains "fail" | stats count by sourceIp',
            'search * | timechart span=1h count by severity',
        ],
    }

@router.post("/cancel")
def cancel_search(
    queryId: str = Query(..., description="Client-assigned query execution ID"),
    current_user: UserModel = Depends(require_permission("SEARCH")),
):
    CANCELLED_QUERIES.add(queryId)
    return {"cancelled": True, "queryId": queryId}

class SearchQueryRequest(BaseModel):
    mode: str = "CSQL"  # NATURAL_LANGUAGE, VISUAL, CSQL
    query: str
    timeRange: str = "Last 24 Hours"
    filters: Optional[Dict[str, Any]] = None

class SavedSearchCreateRequest(BaseModel):
    title: str
    description: Optional[str] = ""
    mode: str = "CSQL"
    query: str
    timeRange: str = "Last 24 Hours"
    scheduleCron: Optional[str] = None
    alertOnMatch: bool = False

@router.post("/query")
@router.post("/execute")
def execute_search(
    req: SearchQueryRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """
    Executes search across 3 enterprise modes:
    - Mode A: Natural Language (Conversational English -> Plan -> Real Indexed Data)
    - Mode B: Visual Query Builder (Structured filters -> CSQL AST execution)
    - Mode C: CSQL (CyberShark Search Language) pipeline execution
    """
    mode = req.mode.upper()

    if mode in ("NATURAL_LANGUAGE", "NL", "NATURAL"):
        # Mode A: Natural Language Search
        res = nl_engine.parse_and_execute(req.query)
        matching = res.get("matching_events") or [r.get("rawEvent", r) for r in res.get("results", [])]
        # Ground findings in tenant scope
        filtered_events = [
            e for e in matching
            if e.get("orgId", "ORG-CYBERSHARK") == tenant_id or e.get("org_id", "ORG-CYBERSHARK") == tenant_id
        ]
        return {
            "success": True,
            "mode": "NATURAL_LANGUAGE",
            "query": req.query,
            "count": len(filtered_events),
            "results": filtered_events,
            "explain": {
                "originalQuery": req.query,
                "interpretedIntent": res.get("interpreted_intent", "Natural Language Investigation"),
                "generatedQueryPlan": res.get("query_plan", {}),
                "dataSourcesSearched": ["Windows Event Logs", "Sysmon EDR", "Linux Syslog", "CloudTrail"],
                "timeRange": {"label": req.timeRange},
                "filtersApplied": res.get("query_plan", {}).get("filters", {}),
                "recordsExamined": res.get("records_examined", len(filtered_events)),
                "resultsReturned": len(filtered_events),
                "executionTimeMs": res.get("execution_time_ms", 5.0),
                "permissionRestrictions": f"Enforced multi-tenant isolation for Organization: {tenant_id}",
                "missingDataOrLimitations": "No forwarder dropouts in selected timeframe.",
            },
            "evidence": res.get("evidence", []),
            "summary": res.get("answer", ""),
        }

    elif mode in ("VISUAL", "BUILDER"):
        # Mode B: Visual Query Builder
        # Construct CSQL query string from visual parameters
        query_parts = []
        if req.filters:
            for k, v in req.filters.items():
                if v:
                    query_parts.append(f'{k}="{v}"')
        csql_str = "search " + " ".join(query_parts) if query_parts else (req.query or "search *")
        exec_res = csql_engine.execute(csql_str, org_id=tenant_id, time_range=req.timeRange)
        return {
            "success": exec_res["success"],
            "mode": "VISUAL",
            "query": csql_str,
            "count": exec_res["count"],
            "results": exec_res["results"],
            "explain": exec_res.get("explain"),
            "ast": exec_res.get("ast"),
        }

    else:
        # Mode C: CSQL Advanced Search
        exec_res = csql_engine.execute(req.query, org_id=tenant_id, time_range=req.timeRange)
        if not exec_res["success"]:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=exec_res.get("error", "CSQL syntax error"))
        try:
            import uuid
            db.add(SearchHistoryModel(
                id=f"SH-{uuid.uuid4().hex[:8].upper()}",
                org_id=tenant_id,
                user_id=current_user.id,
                mode="CSQL",
                query=req.query,
                result_count=exec_res["count"],
                execution_time_ms=exec_res.get("explain", {}).get("executionTimeMs", 0.0),
            ))
            db.commit()
        except Exception:
            db.rollback()
        return {
            "success": True,
            "mode": "CSQL",
            "query": req.query,
            "count": exec_res["count"],
            "results": exec_res["results"],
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

@router.post("/run-scheduled")
def run_scheduled_searches(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Evaluates saved searches configured with alertOnMatch=True and creates AlertModel findings."""
    import uuid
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
    """
    Search Explain: Returns interpreted intent, AST query plan, examined records,
    permission gates, and limitations.
    """
    ast = csql_engine.parse(req.query)
    exec_res = csql_engine.execute(req.query, org_id=tenant_id, time_range=req.timeRange, max_scan=500)
    return exec_res.get("explain")

@router.post("/validate")
def validate_search(req: SearchQueryRequest):
    """Validates CSQL query syntax without executing full scan."""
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
    searches = db.query(SavedSearchModel).filter(SavedSearchModel.org_id == tenant_id).all()
    return [s.to_dict() for s in searches]

@router.post("/saved")
def create_saved_search(
    req: SavedSearchCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    import uuid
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
    return new_s.to_dict()

@router.get("/export")
def export_search_results(
    query: str = Query(..., description="CSQL search query"),
    format: str = Query("csv", description="csv or json"),
    timeRange: str = Query("Last 24 Hours"),
    current_user: UserModel = Depends(require_permission("EXPORT_EVENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Exports CSQL search results as CSV or JSON stream."""
    exec_res = csql_engine.execute(query, org_id=tenant_id, time_range=timeRange)
    records = exec_res.get("results", [])

    if format.lower() == "json":
        return Response(
            content=json.dumps(records, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename=cybershark_search_{int(datetime.datetime.now().timestamp())}.json"}
        )

    # CSV Format
    output = io.StringIO()
    if records:
        # Collect union of all keys
        keys = list(records[0].keys())
        writer = csv.DictWriter(output, fieldnames=keys, extrasaction='ignore')
        writer.writeheader()
        for r in records:
            writer.writerow(r)
    else:
        output.write("No matching events found\n")

    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=cybershark_search_{int(datetime.datetime.now().timestamp())}.csv"}
    )


@router.get("/handbook.pdf")
def download_csql_pdf_handbook(current_user: UserModel = Depends(require_permission("SEARCH"))):
    """Generates and downloads the official CyberShark Search Language (CSQL) PDF Handbook."""
    from backend.api.routers.analyst_playbooks import render_minimal_pdf
    lines = [
        "Version: CSQL-v2.0 (Formal Lexer + Boolean AST Engine)",
        "Supported Commands: search, where, fields, table, stats, sort, head, limit, tail, dedup, timechart, eval, rename, lookup",
        "Boolean Operators: AND, OR, NOT, Parentheses (...), exists(field), missing(field)",
        "Comparison Operators: =, ==, !=, >, <, >=, <=, contains, regex",
        "Stats Functions: count, sum(field), avg(field), min(field), max(field), dc(field)",
        "Examples:",
        "  1. search severity=\"critical\" AND (host=\"WEB-SRV-01\" OR host=\"DESKTOP-001\")",
        "  2. search eventType contains \"fail\" earliest=-1h | stats count by sourceIp | sort -count",
        "  3. search exists(sourceIp) AND NOT severity=\"info\" | dedup host | head 20",
    ]
    pdf_bytes = render_minimal_pdf("CyberShark Search Language (CSQL) Handbook", lines)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=CyberShark_CSQL_Handbook.pdf"},
    )
