# CyberShark Defense AI — AI Investigation & Grounded Reasoning Architecture

## 1. Principles of AI in CyberShark Defense

1. **Evidence-Grounded Reasoning**:
   - The AI Assistant never fabricates event IDs, alert records, or network indicators.
   - Every claim is grounded in verified telemetry IDs retrieved via structured query tools.
2. **Deterministic Translation & Explainability**:
   - Natural language queries from analysts are translated into Abstract Syntax Tree (AST) query bounds against the `EventStore`.
   - Analysts can inspect both the executed AST filters and the resulting raw events.
3. **No Unbounded Autonomy**:
   - AI components cannot execute arbitrary operating-system commands or modify firewall rules without explicit analyst approval.
   - AI investigations produce structured draft recommendations containing:
     - Executive Summary
     - Observed Evidence (with verifiable IDs)
     - Detection Rule Reasoning
     - MITRE ATT&CK Context
     - Recommended Defensive Next Steps
     - Limitations & Unknowns

---

## 2. API Endpoints
- `POST /api/v1/ai/search`: Translates conversational queries (e.g., *"Show critical failed logins from 192.168.1.105 in last 24 hours"*) into bounded inverted index lookups.
- `POST /api/v1/ai/investigate`: Synthesizes an evidence-grounded incident brief for active incidents and alerts.
