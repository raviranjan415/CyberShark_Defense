# CyberShark Defense — Natural-Language Search Engine

## 1. Architecture: Grounded Search vs. Unbounded Chatbots
CyberShark Defense rejects sending raw, unvalidated conversational questions directly to an LLM to generate fictitious or hallucinated answers. Instead, it follows a deterministic six-stage pipeline:

```
[ Natural Language Analyst Query ]
                ↓
    Stage 1: Intent & Entity Extraction
                ↓
    Stage 2: Structured Query Plan Generation (Typed AST)
                ↓
    Stage 3: Pre-Execution Schema & Policy Validation
                ↓
    Stage 4: Execution Against Indexed Event Store
                ↓
    Stage 5: Evidence Grounding & Verification
                ↓
    Stage 6: Structured Response with Real Event Citations
```

---

## 2. Structured Query Plan Schema

The Natural Language Planner converts user intent into a typed JSON structure:

```json
{
  "intent": "failed_logins" | "suspicious_powershell" | "port_scan" | "correlated_auth" | "general_search",
  "filters": {
    "host": "WEB-SRV-01",
    "user": "administrator",
    "source_ip": "198.51.100.24",
    "destination_ip": null,
    "severity": "critical",
    "source": "Windows",
    "event_type": "authentication_failure"
  },
  "time_window": {
    "start_time": "2026-10-25T21:00:00Z",
    "end_time": "2026-10-25T23:00:00Z",
    "relative_minutes": 120
  },
  "text_search": "powershell -enc",
  "limit": 100
}
```

---

## 3. Supported Natural Language Queries
1. *"Show failed logins in the last 30 minutes"*
2. *"Find successful logins following multiple failed attempts from the same IP"*
3. *"Show critical events from web-server-01 during the last 24 hours"*
4. *"Find suspicious PowerShell activity from yesterday"*
5. *"Show events related to IP 198.51.100.24"*
6. *"Find users accessing servers with critical severity alerts"*

---

## 4. Query Validation & Safety Gates
- **Operator Restrictions**: Prohibits any raw SQL strings, shell command sub-expressions, or external network calls.
- **Strict Boundaries**: Time windows default to the last 24 hours if unspecified; limits are capped at 500 events to prevent memory overflow.
- **Honest Negative State**: If the executed plan returns zero matches, the engine responds explicitly: *"No matching events were found in the indexed repository for the specified criteria."*
