from fastapi import APIRouter
from pydantic import BaseModel
from backend.engine.nl_search import nl_search_engine
from backend.engine.ai_analyst import ai_analyst_engine

router = APIRouter(prefix="/ai", tags=["AI SOC Analyst & Grounded Search"])

class QueryRequest(BaseModel):
    query: str

@router.post("/search")
def execute_ai_search(req: QueryRequest):
    return nl_search_engine.parse_and_execute(req.query)

@router.post("/investigate")
def ask_ai_analyst(req: QueryRequest):
    return ai_analyst_engine.investigate(req.query)
