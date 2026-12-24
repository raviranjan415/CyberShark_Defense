# CyberShark Defense · Pilot V3

**18 December 2026 · Forwarder 2.2.0 · One receiver process · Private pilot**

The pilot checks three separate conditions. Can the device authenticate? Has each required log source delivered fresh records? Did the rule engine finish evaluating the accepted records? A green device heartbeat answers only the first question.

## First run and upgrade

1. Use an isolated, access-controlled folder. For an upgrade, stop the previous service and make a consistent backup of the database, event store, spool, secrets, certificates and configuration. Keep the V2 code and offline backup. Test with a copy. Never start the two receivers against the same data directory.
2. On Windows install Python 3.12 with the launcher. Run **Start-Local.bat** from the extracted folder. The first run installs dependencies. Open [the local console](http://127.0.0.1:8080/login). A fresh default installation generates the password for **CSDSADMIN_1011** in **data/initial_credentials.txt**. Change the password and secure the account before enrollment. Existing installations keep their users. Linux startup is in [README](../README.md).
3. For a second computer, follow the [two-machine TLS setup](AI_SOC_RELIABILITY_V2.md). Configure a reachable hostname and trusted certificate, restrict the listening port to authorized sources and use the actual receiver URL on every node. Loopback on a second laptop points back to that laptop. A console alone cannot collect remote Windows logs.
4. In **Forwarder Management**, generate one enrollment token per device. Use the matching installer command privately on the authorized endpoint. Avoid shell history, screen sharing and ticket attachments containing the command. Clear the enrollment variable after first use. Tokens expire after 24 hours by default. Static bootstrap enrollment is off by default. Keep CYBERSHARK_ALLOW_LEGACY_ENROLLMENT=false.
5. For a forwarder upgrade stop the old service first. Preserve its installation ID, protected state file, spool and checkpoints. Re-enroll with a fresh token if changing receiver addresses. Never clone these files to a second device. The Linux installer requires python3-venv and installs dependencies in an isolated environment. Removing the Linux service preserves data and credentials for recovery. Revoke credentials before retiring the machine.
6. The SQLite migration adds monitor and pending evaluation tables plus an optional receipt digest. Older receipts keep their original IDs and lack a payload digest. Coverage begins with newly accepted protocol v2 records. Old receipts and historical logs are not replayed automatically.
7. To roll back, stop delivery, preserve the post-upgrade database and queues separately, restore the matching V2 code, secrets and data together, then reconcile any V3-only records before resuming ingestion. Restoring only the old database can lose recent deliveries. Revalidate every grant, suspension and credential change since the backup.

## Verify collection

Open **Forwarder Management → Log coverage**. Select a device by ID. Confirm the expected sources in the table, then check individual records in **Search & Reporting**. **Source diagnostics** shows what the collector reports. **Log coverage** uses receiver-confirmed records. The browser refreshes coverage about every 15 seconds. The external engine indicator is separate from the built-in receiver.

![Coverage table on an isolated receiver with a synthetic Windows event](coverage-console.png)

The screenshot uses a synthetic API event. It demonstrates the console workflow. It does not establish that a Windows channel was read.

Choose **Monitor** beside a source or **Add expected source** for one that has never reported. Use the exact case-sensitive name shown by the collector, such as `Windows/Security`. Each file uses `File/` followed by its path. Native journal records share `Linux/journald`. Use a measured interval long enough to cover ordinary quiet periods and transport delays. For a controlled drill choose one minute, pause writes to the test source while the agent runs, allow an extra sweep cycle and check Alerts. Resume writes and verify recovery before selecting the operational interval.

| State | Meaning and action |
|---|---|
| OBSERVED | At least one record was seen or monitoring was disabled. No silence alarm is active. |
| WAITING | Newly configured source is in its initial grace period. Check permissions if no records arrive. |
| HEALTHY | Latest accepted arrival and reported event time are within the configured window. Verify content separately. |
| SILENT | No accepted record in the window. Check the source, reader permissions, spool and network. |
| DELAYED | Arrivals continue but reported event times are stale or unavailable. Check backlog and clocks. |
| SNAPSHOT | Process and socket inventory. Inventory and heartbeat traffic do not satisfy log monitors. |
| PAUSED | Administratively suspended or revoked. Check the activity trail before restoring access. |

Source clocks can be wrong. The monitor uses normalized event times, which some collectors or parsers assign when reading a record. Monitor only sources expected to produce regular activity. File truncation, retention, upstream loss and valid quiet periods still need independent checks. Newly discovered source names are grouped after 256 labels per device. Up to 320 rows including explicit expectations are available. The device summary reflects configured monitors only.

The receiver checks gaps about every 15 seconds. It opens one high-severity visibility alert per uninterrupted gap. Fresh delivery, disabling a monitor or pausing a device resolves untouched OPEN gap alerts. An analyst-owned INVESTIGATING alert remains with its analyst. A gap is evidence of missing coverage, not proof of compromise. These alerts bypass automatic model review.

## Recovery and controls

- Receipt protocol v2 stores a pending evaluation job in the receipt transaction. Delivery can be acknowledged before detection finishes. A background task attempts evaluation, and the worker revisits due jobs. A crash after an alert commit can trigger another evaluation. Stable alert IDs prevent duplicate creation for the same event, rule and entity.
- After five failed evaluations, the item remains blocked. Investigate the receiver logs and fix the rule or persistence error. Choose **Retry blocked**, enter a reason, and check that pending and blocked counts return to zero. Retrying applies current rules. In-memory threshold windows still reset on process restart. Monitor disk usage and protect the database because queued jobs can contain sensitive records.
- A reused delivery ID with changed content produces HTTP 409 for newly digested records. Preserve the queue and compare source identity and record generation before replay. Never clear a spool simply to remove an error. Malformed records in delivery quarantine are separate from failed detection work.
- **Suspend** pauses delivery and **Resume** permits reconnection with the existing device secret. Heartbeats continue to check for restored access. A node can buffer during a network partition before it learns of a suspension. **Revoke** invalidates the credential. A fresh enrollment token is required to return. Local device deletion is blocked so audit history and detection jobs are retained.
- **Rotate** immediately invalidates the old secret. Save the replacement through an approved secret manager, stop the agent, update secret_token in the protected state file, then restart and verify new logs. The UI clears the displayed replacement after 90 seconds. Never post a token to a chat or log.
- Monitoring, retry and device controls require MANAGE_FORWARDERS. Viewing quarantined payloads additionally requires VIEW_EVENTS. Global external agent operations are scoped to the built-in organization. Review analyst grants in **Administration → Access**. A previous policy can be restored with a recorded reason. See the [role defaults](AI_SOC_PERMISSIONS.csv).
- Use [alert routing and AI settings](AI_SOC_RELIABILITY_V2.md) for low-risk deferral, threshold rules and model review. The [AI SOC guide](AI_SOC_RELEASE.md) describes the read-only MCP bridge. Inference is optional and disabled by default. Keep model advice separate from analyst dispositions and approvals. Evaluate false negatives against independently labelled source events, including those that generated no alert.

### Management API

All paths are under `/api/v1` and require a signed-in, authorized user. Source changes, retries, suspension, resumption, rotation and revocation are audited.

| Method and path | Request |
|---|---|
| GET /collection-health | Per-device watermarks and counts, without raw job documents |
| PUT /collection-health/{id}/expectation | JSON fields source, minutes (1–10080, or 0 to disable), reason (4–300 characters) |
| POST /collection-health/{id}/retry | JSON field reason, for blocked jobs on this device |
| POST /forwarders/{id}/suspend or /unsuspend | Change device access without replacing its credential |

## Release checks and remaining gates

Run from an isolated extracted copy after installing requirements. Run the process drill on Linux. It creates temporary test data and credentials. Protect and discard that test directory after verification. Do not run it on an endpoint with sensitive sources or real integration credentials.

```sh
python -m pytest -q -rs --tb=short
python scripts/smoke_forwarder_recovery.py
sha256sum -c SHA256SUMS
```

The included SHA256SUMS checks file integrity against the bundled manifest. It is not a publisher signature. The TypeScript console is prebuilt. Rebuild after edits with npm ci and npm run build.

- Python 3.12 on Linux. 290 tests passed, one live Wazuh Engine/Indexer test skipped because no live instance was reachable, three deprecation warnings.
- Two independent agent processes on one host, two files each. The receiver was stopped after 40 records. Agents spooled another 40. After restart all 80 distinct IDs were searchable, each file had 20 records and both local queues and pending evaluations drained.
- Browser check on Chromium with a synthetic API event. Login, monitor save, reload, healthy state, suspend with HTTP 403, resume with successful delivery and monitor disable were exercised.
- SQLite upgrade check with a synthetic V2 receipt. The old record survived and a second migration required no changes.
- The reference pilot is a single Python process with SQLite and local event storage. The included Compose stack is for isolated development. It requires private URL-safe PostgreSQL and Redis passwords. The optional external engine requires separately provisioned credentials and trusted TLS certificates. The example OpenSearch configuration is development-only. Do not publish these services.

Before an enterprise rollout, verify native Windows Security and Sysmon reads, Linux journal permissions and rotation, actual LAN TLS, real connectors and model behavior, per-tenant retention and deletion, disaster recovery, disk pressure, independent security review, signed installers, sustained load and failover. Multi-worker operation requires shared locking, transactional claiming and durable correlation state. No production throughput, detection accuracy or total protection guarantee has been established.
