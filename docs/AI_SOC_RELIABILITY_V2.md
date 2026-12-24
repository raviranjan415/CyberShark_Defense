# CyberShark Defense — Collection reliability and AI SOC operations

Release December 18, 2026. This build extends the earlier AI SOC release and keeps the original console, role management, SOAR workflow and MCP bridge. It is a private-lab release with production-oriented changes. Real protection depends on coverage, deployment, detection quality and response operations.

## What changed

| Area | Previous failure | Updated path |
|---|---|---|
| Endpoint identity | Hostname-only reuse, Windows channel/record IDs could collide | New installs have random installation IDs; receipt IDs include organization, enrolled endpoint and stable source event ID |
| Forwarding | HTTP 200 could delete partially failed batches | Receipt protocol 2 requires ordered matching terminal receipts for every event. Retry or malformed acknowledgement retains the whole batch |
| Crash recovery | Collection progress could advance before data entered the queue | File offsets, Windows channel bookmarks and Linux journal cursor commit with their event rows in SQLite WAL with FULL synchronous mode |
| Backpressure | Full queue could silently drop collected file/channel records | Cursor collectors pause when the spool is full. Generated snapshots are best-effort and overflow is counted |
| Indexing | Dedup reservations could block retry after an indexer failure | V2 bypasses pre-index Redis dedup and uses durable delivery receipts. Local single-event JSONL persistence flushes and fsyncs before exposing records |
| Multiple sources | Fixed paths, optional native dependency silently disabled journald | Repeatable extra files, chosen channels, dynamic file discovery and native libsystemd journal reads |
| Visibility | Heartbeat could appear connected with no real logs | Source counts, errors, queue utilization, version, server-confirmed counts and durable quarantine in Forwarders |
| Analyst triage | Every alert needed manual evidence investigation | Automatic evidence availability/risk assessment, optional budgeted background LLM advice, ML ranking and exact, time-limited routing policies |

### Pipeline

1. Endpoint reads actual source records.
2. Source cursor and event batch commit together in endpoint SQLite.
3. Authenticated HTTPS batch goes to receiver. Every record carries an identity.
4. Receiver validates enrollment, stamps endpoint/tenant, normalizes, persists, checks detections and records durable receipt.
5. Each input receives INDEXED, QUARANTINED or RETRY. The agent removes its oldest queued records only after all corresponding terminal receipts match. A quarantined record remains in the server database, visible to the administrator.
6. Search, correlation, alert grouping, local ML ranking and optional advisory model review operate on retained telemetry. Analyst decisions and SOAR actions stay audited and permission controlled.

A repeated receipt can be returned after a lost network response. Retrying failed batches does not intentionally discard similar content; individual repeated authentication attempts are significant. Historic legacy protocol 1 clients lack the new end-to-end receipt contract. Upgrade collectors to 2.1.0 and keep the new receiver and agent versions together.

## Set up a second laptop or Linux VM

Start locally first as in README.md, finish account security, and stop the local console. Back up current server database, all data and secrets. For production-like tests prefer a valid receiver certificate and owned internal hostname. From a Windows project folder with the local virtual environment installed:

```powershell
.\venv\Scripts\python.exe run_local.py --listen 0.0.0.0 --public-url https://soc.example.internal:8080 --tls-cert C:\certs\fullchain.pem --tls-key C:\certs\privkey.pem
```

Replace the hostname and certificate paths with your real lab/organization configuration. The certificate must match the hostname. Set CYBERSHARK_CA_BUNDLE to a trusted CA PEM for collectors if necessary. Permit TCP 8080 from only your authorized endpoint network. The server defaults to loopback and does not expose project files or event data directories.

For an isolated private lab only, use an RFC1918 IP that belongs to the receiver host:

```powershell
.\venv\Scripts\python.exe run_local.py --listen 0.0.0.0 --public-url http://192.168.1.20:8080 --allow-lab-http
```

Replace the example IP. HTTP exposes credentials and telemetry on the network. Do not use it on untrusted Wi-Fi or production networks. Keep TLS verification on.

1. In Forwarders, generate a new one-time enrollment token for the actual LAN receiver URL. Use the generated platform-specific installer command on the authorized node. Use elevated Event Log permissions for Windows Security channel and log-reader permissions on Linux.
2. Check Source diagnostics. A CONNECTED state alone means the heartbeat was accepted. TELEMETRY_ACTIVE requires recently indexed events.
3. On Windows generate a harmless Application event with an elevated shell or use ordinary system activity, then filter Logs by the device and source. On Linux use a configured test file. Compare source counts, queue pending and Last indexed.
4. To upgrade, first stop the existing forwarder service, back up its installation and buffer, then update the code using the new package/installer. Preserve state file, installation_id, forwarder_buffer.db and old checkpoints. Do not clone the buffer or installation identity to another machine. Re-enroll with a newly generated token if credentials are invalid or revoked. Existing legacy identities remain compatible; new installations receive separate identity even with a matching hostname.

### Source configuration

| Input | Collection mechanism |
|---|---|
| Windows Security, System, Application, PowerShell, Sysmon, Defender, Task Scheduler, WMI, RDP | Native Windows Event Log API, available configured channels |
| Linux journald | Native libsystemd read-only API and persistent cursor |
| Linux auth.log, secure, syslog, audit.log, kern.log, messages | Bounded file tailer, automatically discovers configured files when they appear |
| App, Apache/Nginx, JSON-line and other complete-line local logs | Repeat --file or set CYBERSHARK_EXTRA_LOG_PATHS |
| Remote device or cloud integrations | Existing HEC, syslog and connector routes; configure the source to send logs or provide appropriate connector credentials |
| Process and network snapshots | Existing periodic endpoint snapshot collector |

For extra files in a manual Linux collector run:

```bash
export CYBERSHARK_EXTRA_LOG_PATHS='["/var/log/nginx/access.log","/var/log/nginx/error.log"]'
python -m cybershark_forwarder.forwarder --server https://soc.example.internal:8080 --buffer-dir /private/cybershark/buffer --file /var/log/myapp/audit.jsonl
```

Use the authorized one-time token via the existing installer or private ENROLLMENT_TOKEN environment variable for first enrollment. Run with the same buffer directory on later starts. Use the correct local Python environment with the forwarder package installed.

For services, configure variables in the service account/environment before restarting. CYBERSHARK_WINDOWS_CHANNELS and CYBERSHARK_LINUX_LOG_PATHS accept JSON arrays. Use --profile custom for explicit Windows channels. CYBERSHARK_COLLECT_JOURNAL=false disables journald where another file source already contains those records. CYBERSHARK_BUFFER_MAX_EVENTS defaults to 100000; size the disk and source retention for expected downtime. The queue pauses reliable source readers when full. File records need a newline, and incomplete trailing lines wait for completion. Windows and journal inputs carry native timestamps. JSON inputs may carry timestamps; plain-text records without a successfully parsed timestamp use collection time. Validate timezone and timestamp extraction for each application format before relying on historical correlation. Large records over 1 MiB can pause file/journal collection and require intervention. If the source rotates or vacuums logs faster than the collector reads them, the agent cannot reconstruct deleted records. Review collector errors and retain source logs sufficiently long.

## Alert filtering and automatic investigation

**Raw event retention and analyst filtering are independent.** All valid input records remain searchable within the configured storage/retention limits. Grouping does not erase members.

1. Open AI Triage. Each group displays evidence counts; critical/high severity or verified elevated evidence is automatically prioritized.
2. Select a low/info group and expand Alert routing policies. Use selected alert or enter an exact source, title and host, severity and business justification. Specify 1–30 days.
3. Preview impact over the last seven days (up to 500 eligible candidates). Activation requires both MANAGE_RULES and APPROVE_RULES; the preview is advisory. Policies only defer OPEN low/info alerts with all evidence currently verified and no high/critical evidence, watchlist hit or critical asset indicator. Confirmed positive and uncertain analyst dispositions are not deferred.
4. The queue has All, Priority and Deferred views. Deferred groups remain in All. Mixed-risk groups retain elevated/normal priority. Disable the policy with a reason or let it expire; normal queue priority returns. Creation and disabling are audited.
5. Use original Detection Engineering for CSQL rules, preview/backtesting, thresholds and rule approval. Define source correctly and verify each rule against representative positive and negative examples. A routing policy is never a suppression of detection or an execution instruction.

Evidence lookup uses the available hot event store. If evidence is missing, the policy fails open to normal analyst review. No event is marked a true negative solely from an AI opinion.

### Optional automatic LLM evidence review

The earlier manual provider setup in AI_SOC_RELEASE.md remains supported. Configure approved provider/model names, preferably local inference at first. To start background reviews on explicitly authorized tenants, set in .env:

```dotenv
TRIAGE_PROVIDER=ollama
TRIAGE_URL=http://127.0.0.1:11434/api/chat
TRIAGE_MODEL=your-installed-primary-model
TRIAGE_REVIEW_MODEL=your-installed-review-model
TRIAGE_AUTO_ENABLED=true
TRIAGE_AUTO_ORGS=ORG-CYBERSHARK
TRIAGE_AUTO_INTERVAL_SECONDS=60
```

Use actual installed model names. Each scheduler cycle handles at most one recent open alert across explicitly listed organizations, high severity first, with a six-hour refresh window per alert. Results are stored as advisory evidence and displayed automatically when available. Only a user with VIEW_EVENTS can retrieve advisory detail. Model calls use the existing restricted evidence metadata, timeout, citation checks and abstention rules. No model can modify user roles, record a human verdict, close an incident or execute a response via this worker. The system defaults to disabled for remote inference. MCP remains read-only for triage/search. Existing SOAR workflows require authorized approval and execution.

## Verification

Run the automated suite in a disposable copy:

```bash
python -m pytest -q -rs --tb=short
```

The verification run on Python 3.12 and Linux passed 280 checks with one skipped live Wazuh Engine/Indexer test and three dependency deprecation warnings. Coverage includes same-host installations, per-device event IDs, replay after terminal acknowledgement, malformed-event quarantine, partial mocked indexing failure, simulated disk failure, full-spool backpressure, incomplete file lines, log discovery, journal cursor resume, acknowledgement validation, reversible routing and background advisory budget. Existing role/session/rollback regressions remain in the suite. The compiled TypeScript frontend built successfully.

A separate local HTTP smoke test used two actual agent processes, four source files and a real receiver process with a disposable SQLite database. It deliberately terminated and restarted the receiver. All 40 initial events and 40 outage-buffered events were searchable after restart (80/80 unique IDs), and both spools drained. Run `python scripts/smoke_forwarder_recovery.py` in a disposable copy with the port free. It creates a private temporary folder with synthetic logs and an isolated server database; delete that folder after inspecting it because it also contains lab credentials. This is a local-network simulation, and does not replace a two-physical-machine test.

## Research and design references

These are design references researched for the update. The implementation is CyberShark-specific; no third-party repository source was copied into this build.

| Reference | Implemented design idea |
|---|---|
| [Splunk — Put the Agentic SOC to Work, December 15, 2026](https://www.splunk.com/en_us/blog/security/put-the-agentic-soc-to-work-with-splunk-enterprise-security.html) | AI-assisted triage, approvals and auditability are already emerging in commercial tools |
| [Microsoft Ignite 2026 Sentinel updates, November 17](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/ignite-2026-whats-new-in-microsoft-sentinel/4571174) and [Sentinel Agentic Workbench, December 15](https://techcommunity.microsoft.com/blog/microsoftmissioncriticalblog/sentinel-agentic-workbench-building-an-open-source-multi-agent-soc-on-microsoft-/4582397) | Unified connector health, normalized ingestion, constrained AI investigation and reversible response |
| [Splunk — Protect against loss of in-flight data](https://help.splunk.com/en/splunk-cloud-platform/forward-and-process-data/forwarding-and-receiving-data/10.7/perform-advanced-configuration/protect-against-loss-of-in-flight-data) | Retry until receiver acknowledgement |
| [Microsoft Learn — Windows event collection](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-windows-events) and [DCR examples](https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/data-collection-rule-samples) | Select input channels and separate collection from classification |
| [Fluent Bit Tail input](https://github.com/fluent/fluent-bit-docs/blob/master/pipeline/inputs/tail.md) | Persistent file offsets |
| [Wazuh logcollector](https://github.com/wazuh/wazuh/tree/main/docs/ref/modules/logcollector) | Distinct input collectors, central decoding/detection |
| [Sigma specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md) | Scope detection logic to known sources |
| [Tracecat](https://github.com/TracecatHQ/tracecat) and [NullShift](https://github.com/hegazi-sec/nullshift) | Deterministic investigation plus AI-supported operator workflow |
| [Can Risk-Based Alerting Mitigate Cybersecurity Alert Fatigue?](https://arxiv.org/abs/2609.02465) | Risk-based prioritization as a baseline for model review |
| [Possibilities and limitations of LLMs for SOC alert classification and prioritisation](https://doi.org/10.1016/j.eswa.2026.133194), December 15, 2026 | Validate accuracy with representative labels and keep human review |

## Before enterprise rollout

This is an incremental engineering release. No product can guarantee complete protection from all security threats or perfect inference. Validate:

- Live Windows event channels, audit policy, Sysmon install, permission and certificate configuration, actual Linux journal entries, and a physical multi-machine LAN/TLS deployment. The native Linux API was queried in the development environment, which contained no journal entries; record resume is tested with fixtures.
- Live OpenSearch failure and recovery, persistence/replication and backup-restore, Redis and Wazuh, per-source ingestion rates and collector resource limits, API request body limits at a reverse proxy, storage growth and retention. The new receipt table has no automatic pruning. Keep receipts for the maximum replay/offline horizon and plan retention before pruning them.
- Multi-worker/high-availability receiver semantics. Receipt processing is serialized within one process. JSONL is the local-mode store with a bounded hot cache, and no cross-store transaction guarantees atomic detection completion with receipt persistence. A crash between indexing and detection/receipt commit can leave duplicate processing or missing detection; reconcile detections using retained raw events. Journal gaps and rotated/deleted files need monitoring.
- Source-specific rule coverage, missing-source detection, threat models, independent TP/FP/TN/FN evaluation, recall and precision across benign/attack ground truth, and live dual-model quality. Existing CSQL/Sigma and connector capabilities have varying coverage; live cloud/EDR APIs and containment were not exercised.
- Real SOAR connector results on controlled endpoints and least privilege approvals. MFA enforcement, secret management, immutable external audit storage, tenant penetration testing, disaster recovery, and 100–2000 concurrency benchmarks require dedicated validation before a company relies on it.

Retain human review for uncertain and elevated alerts. Measure ingestion completeness, detection quality and response correctness separately before rollout.
