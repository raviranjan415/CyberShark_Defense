# Cross-Tenant MSSP Isolation & MCP Integration Report (B21)

- **Tenant Boundary Enforcement:** Cross-organization queries from Org B into Org A blocked on Incidents (`HTTP 403`), SOAR Runs (`HTTP 404`), Detection Rules (`leaked=0`), Investigation Chat (`HTTP 403`), and CSQL Events (`0` hits).
- **Model Context Protocol (`cybershark_mcp/server.py`):** JSON-RPC `tools/list` exposed `18` read-only tools. Authenticated `L2_ANALYST` invoked `list_alerts`, `list_incidents`, `entity_risk`, and `search_events` cleanly, while receiving `403 Forbidden` on `get_source_health`; `ORG_ADMIN` succeeded on `get_source_health`.
