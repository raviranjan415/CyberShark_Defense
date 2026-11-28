# CyberShark Defense AI — Known Operational Limitations

1. **External Cloud Vendor APIs:** AWS CloudTrail (`boto3`), Microsoft Entra ID Graph API, Wazuh Server API, and external remote TAXII 2.1 polling require customer-supplied credentials and are classified as `BLOCKED` until configured in an authorized customer environment.
2. **Single-Node EventStore Scaling:** `EventStore` holds up to `MAX_IN_MEMORY_EVENTS = 100000` per process backed by JSONL (`./data/events.jsonl`) and SQLite default (`cybershark.db`). Multi-node HA and >100k hot-window retention require PostgreSQL and distributed search storage.
3. **Standalone Port 514 Syslog Socket & SAML/OIDC SSO:** Syslog ingestion is available via `POST /api/v1/ingest/syslog` and forwarder tailing; binding raw privileged UDP/TCP port 514 and SAML 2.0 / OIDC SSO are scheduled on the enterprise roadmap.
4. **Windows Security Channel Privileges:** Collecting the Windows `Security` event log requires running the forwarder service with `LocalSystem` or `Event Log Readers` membership; otherwise `WindowsEventLogCollector` reports the exact access-denied error in `collectionErrors`.
