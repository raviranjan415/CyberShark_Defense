# CyberShark Defense • Operator guide

The [v2 collection reliability guide](AI_SOC_RELIABILITY_V2.md) supersedes earlier test counts and adds multi-source collection, receipt recovery, alert routing and automatic advisory review.

## First review in a clean lab

Use a private local instance. Open the [API console](http://127.0.0.1:8080/docs). Sign in through POST /api/v1/auth/login using your identifier and password, plus the MFA step if enabled. Supply the returned access token in Authorize. Keep it private. Use a test account with MANAGE_CONNECTORS for ingest. Send the following JSON to POST /api/v1/events/ingest once, changing the ID on each repeat.

```json
{
  "id": "LAB-GATEWAY-001",
  "category": "ai_security",
  "eventType": "unauthorized_tool_call",
  "source": "AI gateway",
  "host": "lab-host",
  "severity": "high",
  "rawLog": "Policy denied tool invocation"
}
```

Open AI Triage with the administrator account. Look for **Unauthorized AI tool request** on lab-host. Choose **Analyze evidence**. The linked event should include LAB-GATEWAY-001. Without a model, the local check confirms evidence availability and leaves the decision to you. Record **Uncertain** with a reason for this synthetic signal. Avoid training production rankings with lab decisions.

This integration consumes explicit gateway labels. It does not inspect arbitrary prompts or provide a gateway. Both ai_security and llm_security are recognized categories.

| Gateway event type | Rule | Severity |
|---|---|---|
| prompt_injection_blocked | AI-001 | Medium |
| sensitive_output_blocked | AI-002 | High |
| unauthorized_tool_call | AI-003 | High |
| ai_data_exposure_confirmed | AI-004 | Critical |

## Reducing repetitive reviews

GET /api/v1/ai/triage?hours=24&limit=250 groups the newest open or investigating alerts within the selected organization. The time window supports 1–168 hours and the response covers up to 500 alerts. Matching host, title, source, category, technique and severity are grouped in fixed 15-minute UTC intervals. Unknown hosts remain separate. Each original alert remains accessible. Check the time range and sample limit before interpreting counts.

PUT /api/v1/ai/triage/{alert_id}/review takes a decision of TRUE_POSITIVE, FALSE_POSITIVE or UNCERTAIN and a 4–300 character reason. The latest review per alert is used. The tenant's most recent 2,000 decisive labels are eligible for training. A balanced logistic regression ranks unreviewed alerts once the training data contains at least ten labels of each decisive class. It uses severity, source, category, technique and title. The ranking score is uncalibrated. Reviews do not close alerts or initiate containment.

Track precision on reviewed alerts as TP / (TP + FP). Review a random sample of low-ranked alerts to check for bias. Missed attacks and true negatives require independent ground truth covering activity outside the alert queue. No detection-rate or fatigue-reduction percentage is claimed.

## Optional model review

POST /api/v1/ai/triage/{alert_id}/explain verifies up to 12 linked event references against the organization's available events. Missing evidence results in abstention. This triage path sends event aliases, normalized severities, numeric event codes where available and a validated technique ID to the model. Raw logs, host names and user names stay out of this request. The separate AI report feature has its own configuration.

Create a private .env in the project root with only the settings you need. Restart after editing. The default TRIAGE_PROVIDER=off requires no model or API key. To use an existing local Ollama service, replace both example names below with distinct installed model IDs.

```dotenv
TRIAGE_PROVIDER=ollama
TRIAGE_URL=http://127.0.0.1:11434/api/chat
TRIAGE_MODEL=your-primary-model
TRIAGE_REVIEW_MODEL=your-review-model
```

For a compatible JSON-capable Chat Completions provider, use TRIAGE_PROVIDER=compatible, the complete HTTPS endpoint in TRIAGE_URL and a private TRIAGE_API_KEY. HTTP is accepted only on loopback. Check organizational approval before enabling any remote provider. Never put a model key in a VITE variable or the browser.

Urgent or uncertain results can require a second model. Missing independent review, invalid citations, provider errors, high uncertainty or disagreement leave the assessment with an analyst. A model citation is a pointer to evidence. Validate the reasoning yourself. No model can approve an action through this feature.

## Account administration

The [matrix](AI_SOC_PERMISSIONS.csv) is generated from backend/api/deps.py. The backend applies grants and denials in addition to the role. Denials override role defaults. Use **Default** to remove an exception. Additional endpoint checks, role restrictions and tenant boundaries still apply. Triage requires VIEW_ALERTS and BASIC_AI_QUERY. Explanation adds VIEW_EVENTS and recording a review adds REVIEW_ALERTS.

* A super administrator can select an organization in Administration. Check the selected organization and account ID before saving. Individual exceptions on a SUPER_ADMIN require changing that account's role first.
* Organization and security administrators cannot edit other administrators or delegate beyond their authority. MANAGE_USERS and MANAGE_ORGANIZATIONS are role-controlled. An administrator cannot change their own access. Keep an independent recovery administrator.
* A permission change is checked on subsequent protected API requests. A browser screen can lag until refresh or refocus. **Force Logout** revokes active sessions. **SUSPENDED** blocks sign-in and revokes sessions. Restoring access does not resurrect revoked sessions.
* Restore returns the role, status and exceptions to their state before the selected change. Review intervening changes first. The last 30 access history records are available for restoration. Restoration creates its own audit record. Account deletion, password changes, lost MFA secrets and physical endpoint actions are outside this rollback.

For automation, GET /api/v1/users/{id}/access first. Use the returned revision with PUT on the same path. Include both grant and deny arrays in full, preserving unrelated exceptions. Optional role and status fields update the same policy. A reason is required. A stale revision returns 409. Reload and inspect it before retrying.

```json
{"revision":"replace-with-current-revision","grant":[],"deny":["SEARCH"],"reason":"Temporary incident restriction"}
```

POST /api/v1/users/{id}/access/{entry_id}/rollback takes the current revision and a new reason. The entry ID comes from history. Use the same organization throughout the operation.

## MCP and response automation

Configure your MCP client to launch the virtual environment's Python with arguments `-m cybershark_mcp.server` from the project directory. Pass CYBERSHARK_API_URL=http://127.0.0.1:8080 and CYBERSHARK_API_TOKEN through the client's private process environment. Use a dedicated, least-privileged account's current access token. Replace expired or rotated tokens. Do not supply a refresh token. The stdio bridge declares protocol 2024-11-05. Confirm compatibility with your client.

Try triage_queue with {"hours":24,"limit":25}. Other tools include list_alerts, list_incidents, entity_risk, search_events, ueba_analyze and map_severity. The bridge exposes no permission editor or containment command. Tool output may contain sensitive untrusted event data. Only connect authorized clients.

SOAR request, approval and execution use distinct permissions. A failed engine dispatch is recorded as DISPATCH_FAILED. Local action history cannot confirm endpoint state. Verify results and any reversal directly on a controlled endpoint before using a live connector.

## Verification and deployment limits

A clean Python 3.12 Linux test copy ran `python -m pytest -q -rs --tb=short` with **272 passed, 1 skipped and 3 warnings**. Run this only in an isolated copy with a disposable test database. The suite uses synthetic records and simulated provider and engine responses. The live Wazuh Engine/Indexer check was skipped because the services were unavailable.

Coverage includes 12 role logins against seven selected API routes, grant and deny persistence, stale revisions, rollback, session rotation, forced logout, MFA enrollment, tenant boundaries, AI gateway ingestion, review, model response checks and failed SOAR dispatch. The frontend build succeeded. A Chromium smoke test used the bundled console through run_local.py to sign in, revoke search, restore it, record a review and reopen the account and policy pages.

The Windows batch wrapper, physical endpoints, live model quality, real organization accounts, production upgrade data, remote MCP clients and high availability or load targets remain unverified. The project retains browser token storage and optional MFA. Before external deployment, review authentication, secret handling, TLS, database recovery, mail delivery, connector permissions and tenant isolation. Replace example infrastructure passwords and enable certificate verification. Benchmark with representative traffic and independently reviewed incident labels. This local release has no production certification or commercial SIEM feature-parity guarantee.
