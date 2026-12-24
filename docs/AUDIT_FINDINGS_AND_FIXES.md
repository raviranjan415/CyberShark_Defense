# CyberShark Defense — Audit, Test & Fix Report

Method: installed from `requirements.txt` (Python 3.12), ran the existing suite, read the detection/ingest/config code,
and probed the detection engine with a 26-scenario attack/benign corpus (now `tests/test_detection_fp_fn_corpus.py`).

## Results
| | Before | After |
|---|---|---|
| Existing suite | 7 failed / 125 passed | all pass |
| Full suite incl. new tests | – | **244 passed, 1 skipped** |
| Detection corpus (26 scenarios) | precision 0.52, recall 0.80 (11 FP, 3 FN) | precision 1.00, recall 1.00 |

**Caveat:** the corpus was written by the same person who fixed the engine, so 1.00 is a regression gate, not a field FP-rate. Real FP rates need replay of your own production logs and public datasets (e.g. EVTX-ATTACK-SAMPLES, Splunk attack_data). Zero false positives is not achievable in any SIEM; the goal is measured, tunable precision.

## Detection defects fixed (`backend/engine/detection_engine.py`)
1. Raw-substring auth matching: any text containing `4625`/`4624` (ports, PIDs) counted as logon events -> fake brute-force + "successful logon after failures" CRITICAL. Now requires EventID context.
2. `"fail"+"auth"` in event type matched e.g. "Auth service health check failed". Now explicit login/logon/authentication failure patterns.
3. `-enc` substring matched `-Encoding utf8` -> CRITICAL on benign scripts (also in seeded rule DET-001, plus `bypass` alone). Now PowerShell prefix-aware `-e/-enc/-EncodedCommand` + payload.
4. Missed: Office app -> PowerShell/cmd/wscript without encoding; mimikatz run under a renamed binary (`sekurlsa::` etc.). Now detected.
5. Sequence rule fired CRITICAL after only 3 failures (a typo'd password). Now >=5; critical only if external source or >=10 failures.
6. Lock-out pattern (one user, one internal IP, <10 failures) downgraded to medium.
7. Sysmon 10 on LSASS alerted for every accessor (Defender etc.). Now checks GrantedAccess (VM_READ) and trusted accessors, verifying image path when present. Sysmon 8 no longer blanket-critical.
8. Persistence rule: every 4698/4720/group change was HIGH, and 4728/4732/4756 were mislabelled T1053.005. Now per-event technique, OS-created tasks ignored, privileged-group changes high.
9. Wrong ATT&CK labels: T1046 under "Reconnaissance" (it is Discovery; external scans now T1595), FIM mapped to one catch-all technique -> path-class mapping.
10. FIM `/bin/` substring matched any `.../bin/` directory -> prefix match.
11. Port scan: no allowlist possible (suppression never consulted) and counted ports across unrelated destinations. Same gap fixed for TAMPER/XDR/EDR/WATCHLIST/TI rules.
12. Incident grouping merged unrelated incidents by substring (user `root`, IP `10.0.0.1` vs `10.0.0.15`). Now exact-token.
13. Unbounded memory growth (`_dedup_cache`, threshold state); swallowed exceptions replaced with logging.

## Platform defects fixed
* **CRITICAL – published secrets:** hard-coded JWT signing key (also the key source for stored connector credentials), enrollment token, and a published password for all seeded accounts including SUPER_ADMIN. Now random per-install secrets (persisted 0600) / `CYBERSHARK_SEED_PASSWORD`; test/dev/demo keep the fixture password. **Action for existing installs: rotate; re-enter connector credentials (old key changes).**
* Backup/restore ignored `DATABASE_URL` and the event path (backed up nothing in non-default setups), copied a live SQLite file (torn-write risk), and reported success. Now uses configured paths, SQLite online backup, SHA-256 manifest, explicit warnings for non-file DBs.
* UEBA and entity-risk (RBA) endpoints advertised in README/tests did not exist -> implemented (`backend/engine/ueba.py`), deterministic and explainable.
* `get_aggregations` silently truncated hosts to 25 (`top_n` param added).
* Tests: stale connector-status expectation, hard-coded 2026-11-25 syslog timestamps, cross-test engine state leakage (singleton dedup), random-IP collision with seeded data.

## Added
`severity_map.py` (+ `docs/SEVERITY_MAPPING.md`), `rule_catalog.py` (+ `docs/RULES_CATALOG.md`: ATT&CK, NIST CSF 2.0, ISO 27001:2022, CIS v8, CERT-In category per rule), 45 new tests.

## Round 2: roles, lockout, performance
**Method:** logged in as every seeded role (SUPER_ADMIN, L3, L1, AUDITOR, EMPLOYEE) plus unauthenticated and called every parameter-free GET endpoint (~190 routes). No 5xx anywhere.

* **Broken access control (OWASP A01) – fixed.** EMPLOYEE (only `VIEW_LOGS`) could read ~64 endpoints: alerts, threats, vulnerabilities, connectors, detection rules, DFIR, evidence, SOAR, search. Routers now enforce `require_any_permission(VIEW_ALERTS | VIEW_AUDIT | VIEW_PROVENANCE)` (search: `SEARCH | VIEW_EVENTS`). Agent enroll/heartbeat stay token-authenticated; only the dashboard GETs are guarded. Verified by `tests/test_rbac_and_lockout.py` (24 tests: role matrix, unauthenticated, privilege boundaries).
* **Login protection – verified working:** 5 wrong passwords lock the account for 15 min (correct password is then refused), per-IP limiter returns 429 after 5 failures, and failed/locked attempts are persisted (`LoginAttemptModel`).
* **Performance – O(n^2) fixed.** Every event swept *all* sliding-window state and ran 2 ORM queries under a global lock. Measured single-thread: 2,400 events 196 EPS (5.1 ms/event, growing) -> ~2,200 EPS (0.45 ms, flat). Sweep now every 5 s with exact per-key trimming; rules/indicators cached per tenant and invalidated by ORM events (a new indicator applies immediately; test included). Memory: ~3 MB for 300 events in the benchmark, state pruned by the sweep.
* **Unauthenticated endpoints still open (by design, review):** `/roles`, `/permissions` (RBAC model disclosure, low), `/reports/catalog`, `/mitre/techniques`, forwarder installers, health.

## Round 3: requirements check (everything you asked for, verified against code)
| Your requirement | Status | Evidence |
|---|---|---|
| Frontend works | **Was broken, fixed** | `LoginPage.tsx` had unresolved git merge-conflict markers: `tsc`/`npm run build` failed and the login page could not compile. Resolved (HEAD version; the other branch imported a non-existent `utils/security.ts`). `tsc` clean, `vite build` OK, CI + a test now block conflict markers. |
| File size / complexity | Improved | App entry JS 1,594 KB -> 253 KB (route-level lazy loading + vendor chunks); engine O(n^2) -> flat (round 2). |
| Forwarder -> server -> detection real-world | **Verified live** | Real server + real forwarder process tailing an auth log: enrolled, sent 8 events, heartbeat OK, status TELEMETRY_ACTIVE; produced `Brute Force (high, T1110.001)` then `Sequence Match (critical, T1078)` and 1 grouped incident. |
| Syslog receiver (real network) | Hardened | UDP flood was unbounded (task per datagram = memory DoS), no source allowlist, no TCP idle timeout/connection cap. Added `SYSLOG_ALLOWED_SOURCES`, in-flight cap with drop counter, idle timeout, client cap; socket-level tests. |
| Alert notifications (email/Slack/webhook) | **Was missing, added** | `backend/engine/notifier.py`: webhook/Slack/Teams JSON + SMTP, severity threshold, async, SSRF guard (blocks loopback/private/metadata), retries. Wired into alert creation; end-to-end tested. |
| MCP | **Was missing, added** | `cybershark_mcp/server.py` (stdio JSON-RPC, no dependencies, read-only tools: alerts, incidents, entity risk, CSQL search, UEBA, severity mapping). |
| Per-role testing incl. writes | Done | Swept every POST/PUT/PATCH/DELETE route as each role. AUDITOR (read-only) and EMPLOYEE could create/modify assets, evidence (chain of custody!), investigations, DFIR jobs: now 403 (`require_write_access`, segregation of duties). L1 keeps its "request -> L2/L3 approves" workflows (gating is in handlers). |
| Rate limiting | Login verified; **API-wide added** | Sliding-window limiter (default 1200/min/client, 429 + Retry-After; ingest/health exempt). |
| UEBA / entity risk | Fixed | `/detection-engine/entity-risk` was defined twice (my first version was shadowed); merged into the live one, now includes UEBA user risk and `riskLevel`. |
| Timestamps | Fixed | 20 places emitted `...+00:00Z` (invalid ISO 8601, `Invalid Date` in browsers); health endpoint and event timestamps now valid. |

### Gap analysis vs Splunk / Sentinel / QRadar (from code inspection, not hands-on testing of those products)
Present: CSQL search + saved/scheduled searches, hunts, correlation + dedup, incidents, SOAR playbooks with approval gating, threat intel, MITRE mapping, RBAC (7 roles), TOTP MFA, hash-chained audit, multi-tenant, forwarder + HEC + syslog, PDF/CSV reports, NL query.
**Absent in code:** SSO (SAML/OIDC), STIX/TAXII/MISP feed ingestion, NetFlow/IPFIX/Zeek/Suricata parsers (QRadar's flow strength), Sigma import/export (claimed in my first prompt, not present), real cloud connectors (AWS/Azure/GCP: only seed data/keywords), Kafka/queue-based ingestion and horizontal scale, cross-worker rate-limit/lockout state, MFA enforcement policy, data-model acceleration (Splunk CIM/ASIM equivalents are partial). These are product-roadmap items, not bugs; none were built in this pass.

### Still honest limits
* Seeded detection rule DET-001 is fixed for new DBs only.
* `LoginPage` uses the simpler HEAD design; the fancier branch (animated background) was dropped because it depended on a missing file.
* Notifications are configured by environment variables only (no UI/API to manage channels yet).
* Frontend was built and type-checked but not exercised in a browser; Playwright/E2E UI tests do not exist.
* Single-process, SQLite, synthetic-load numbers only.

## Still NOT covered after round 2 (partly addressed above)
* **Feature-gap analysis vs Splunk / Sentinel / QRadar was not performed.** Only a small part of what these products do was compared.
* Login limiter state (`LOCKED_IPS`) is in-process memory: it resets on restart and is not shared between workers; the client IP is `request.client.host`, so behind a reverse proxy all users share one IP (one attacker can lock everyone out). Needs a shared store (Redis) and trusted-proxy handling.
* Forwarder/connector: existing tests (e2e enrol -> ingest -> alert) pass, but no real Windows/Linux host, Wazuh, OpenSearch, Kafka or cloud connector was tested.
* Throughput above is single-process, SQLite, synthetic events; it is not a capacity claim for production. Single global lock still serialises detection.
* Roles tested: SUPER_ADMIN, L3, L1, AUDITOR, EMPLOYEE. Write/POST/DELETE endpoints per role were not swept, only the explicit privilege-boundary cases.

## NOT done / still open from round 1
* Existing databases keep their old seeded rule DET-001; update it manually.
* Sentinel/Splunk/Wazuh mappings and CERT-In categories are advisory; confirm with compliance. CERT-In retention/log-sync duties are not verified here.
* Bandit still lists: `xml.etree` parsing of Windows event XML in the forwarder (use defusedxml), SHA-1 in the Windows collector, ~20 `try/except/pass`. Not changed.
* Frontend (React) not built or tested here; no `npm run build`, no browser tests. Live OpenSearch/Redis/Postgres/Wazuh paths untested (no containers available). No load test beyond existing benchmark test.
* Per-event DB queries inside `process_event` under a global lock cap throughput; needs caching/batching before large-scale claims.
* No MFA/forced password change on first login for seeded accounts; no `pip-audit` run.
