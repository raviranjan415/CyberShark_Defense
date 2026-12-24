import json, subprocess, sys
from cybershark_mcp.server import handle, TOOLS


def test_initialize_and_tool_listing():
    r = handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert r["result"]["protocolVersion"] and r["result"]["capabilities"] == {"tools": {}}
    names = {t["name"] for t in handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]}
    assert names == set(TOOLS) and {"list_alerts", "search_events", "entity_risk"} <= names
    assert handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_every_tool_is_read_only():
    for n, t in TOOLS.items():
        if t["http"]:
            m, path, _ = t["http"]
            assert m == "GET" or path.endswith(("/search/query", "/ueba/analyze")), n  # POST used only for read-style queries


def test_tool_call_routes_to_api_and_reports_errors_in_band():
    calls = []
    def fake(method, path, query, body):
        calls.append((method, path, query, body)); return {"ok": True}
    r = handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_alerts", "arguments": {"limit": 5}}}, fake)
    assert calls[0] == ("GET", "/api/v1/alerts", {"limit": 5}, None) and not r["result"]["isError"]
    r = handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "search_events", "arguments": {"query": ""}}}, fake)
    assert r["result"]["isError"]
    r = handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "nope"}}, fake)
    assert r["result"]["isError"]
    assert handle({"jsonrpc": "2.0", "id": 6, "method": "bogus"})["error"]["code"] == -32601


def test_map_severity_tool_is_local():
    r = handle({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "map_severity", "arguments": {"severity": "critical"}}})
    assert json.loads(r["result"]["content"][0]["text"])["sentinel"] == "High"


def test_stdio_roundtrip_subprocess():
    p = subprocess.run([sys.executable, "-m", "cybershark_mcp.server"], input='{"jsonrpc":"2.0","id":1,"method":"tools/list"}\nnot-json\n',
                       capture_output=True, text=True, timeout=20)
    lines = [json.loads(x) for x in p.stdout.strip().splitlines()]
    assert len(lines[0]["result"]["tools"]) == len(TOOLS) and lines[1]["error"]["code"] == -32700
