from fastapi import APIRouter, Depends
from pydantic import BaseModel
from backend.engine.nl_search import nl_search_engine
from backend.engine.ai_analyst import ai_analyst_engine
from backend.database.models import UserModel
from backend.api.deps import require_permission, get_current_tenant_id

router = APIRouter(prefix="/ai", tags=["AI SOC Analyst & Grounded Search"])

class QueryRequest(BaseModel):
    query: str

@router.post("/search")
def execute_ai_search(
    req: QueryRequest,
    current_user: UserModel = Depends(require_permission("BASIC_AI_QUERY")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    res = nl_search_engine.parse_and_execute(req.query)
    if isinstance(res, dict) and "results" in res:
        res["results"] = [
            r for r in res["results"]
            if (r.get("orgId") or r.get("org_id") or "ORG-CYBERSHARK") == tenant_id
        ]
    return res

@router.post("/investigate")
def ask_ai_analyst(
    req: QueryRequest,
    current_user: UserModel = Depends(require_permission("BASIC_AI_QUERY")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return ai_analyst_engine.investigate(req.query, org_id=tenant_id)
