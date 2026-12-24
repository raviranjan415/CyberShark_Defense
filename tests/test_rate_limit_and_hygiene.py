import pathlib, re
from fastapi.testclient import TestClient
from backend.api.rate_limit import SlidingWindowLimiter
from backend.main import app


def test_sliding_window_limiter_unit():
    l = SlidingWindowLimiter()
    assert [l.check("a", 3, now=t) for t in (0, 1, 2)] == [0, 0, 0]
    assert l.check("a", 3, now=3) > 0            # 4th request inside the window is refused
    assert l.check("b", 3, now=3) == 0           # other clients unaffected
    assert l.check("a", 3, now=61) == 0          # window slides


def test_api_returns_429_with_retry_after_when_limit_exceeded(monkeypatch):
    monkeypatch.setenv("CYBERSHARK_API_RATE_LIMIT_PER_MIN", "5")
    from backend.api import rate_limit
    rate_limit.limiter._hits.clear()
    c = TestClient(app)
    codes = [c.get("/api/v1/roles").status_code for _ in range(8)]
    assert 429 in codes and codes[0] != 429
    r = c.get("/api/v1/roles"); assert r.status_code == 429 and "retry-after" in {k.lower() for k in r.headers}
    assert c.get("/health").status_code != 429     # health is exempt
    rate_limit.limiter._hits.clear()


def test_no_merge_conflict_markers_in_source():
    root = pathlib.Path(".")
    pat = re.compile(r"^(<{7} |={7}$|>{7} )", re.M)
    bad = [str(p) for d in ("src", "backend", "cybershark_forwarder", "cybershark_mcp", "tests")
           for p in (root / d).rglob("*") if p.suffix in (".py", ".ts", ".tsx", ".json", ".md") and "node_modules" not in p.parts
           and pat.search(p.read_text(encoding="utf-8", errors="ignore"))]
    assert not bad, f"unresolved merge conflict markers: {bad}"


def test_timestamps_are_valid_iso8601_utc():
    import datetime
    c = TestClient(app)
    ts = c.get("/health").json()["timestamp"]
    assert "+00:00Z" not in ts and ts.endswith("Z")                      # was '...+00:00Z' -> 'Invalid Date' in browsers
    datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    src = "".join(p.read_text(encoding="utf-8") for p in pathlib.Path("backend").rglob("*.py"))
    assert 'timezone.utc).isoformat() + "Z"' not in src
