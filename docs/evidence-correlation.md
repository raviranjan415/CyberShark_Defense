# CyberShark Defense AI — Evidence Correlation & Relationship Graphs

## 1. Evidence Model & Relationships

The CyberShark correlation engine links heterogeneous security entities into an interactive investigation graph.

### Supported Entity Node Types
- `EVENT`: Normalized security log record.
- `ALERT`: Rule-generated or threshold-triggered security alert.
- `INCIDENT`: Correlated multi-stage security case.
- `ASSET`: Monitored endpoint, server, or cloud workload.
- `USER`: Identity or credential principal.
- `IP`: Source or destination IPv4/IPv6 address.
- `IOC`: Threat intelligence indicator (file hash, malicious domain, C2 IP).

### Relationship Edges
- `TRIGGERED_BY`: Alert linked to underlying telemetry event.
- `AFFECTS_ASSET`: Event or alert occurring on a monitored host.
- `ASSOCIATED_USER`: Event tied to a specific account identity.
- `COMMUNICATED_WITH`: Network connection between asset and IP.
- `MATCHED_IOC`: Telemetry field matching active threat intelligence.

---

## 2. Interactive Graph Capabilities
- **Expansion**: Analysts can double-click any entity node to fetch related events from `EventStore`.
- **Filtering**: Filter graph by entity type, severity, and temporal proximity.
- **Export**: Export investigation graph as JSON evidence bundle with SHA-256 integrity hash.
