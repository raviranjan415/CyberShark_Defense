# CyberShark Defense AI — Known Operational Limitations

## 1. Documented Gaps & Current Boundaries

To maintain engineering integrity, the following limitations are explicitly documented:

1. **Proprietary Cloud EDR Connectors**:
   - Direct API collectors for commercial cloud EDRs (CrowdStrike Falcon, Microsoft Defender for Endpoint) require active vendor API tenant credentials and are categorized as `EXTERNAL INTEGRATION REQUIRED`.
2. **Local Single-Node vs Distributed Clustering**:
   - In the local development configuration, `EventStore` operates as an in-memory inverted index backed by disk snapshots. High-volume multi-terabyte enterprise deployments require provisioning OpenSearch or Elasticsearch clusters.
3. **Automated Response Safety**:
   - The platform intentionally does not allow AI models to autonomously execute host operating system shell commands or firewall rules. All critical SOAR containment requires Super Admin or L3 Analyst approval.
