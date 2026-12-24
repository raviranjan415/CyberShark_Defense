# CyberShark Defense — Infrastructure & Total Cost Analysis (Evidence + Estimates)

All hardware & storage multipliers below are explicitly categorized as **[MEASURED]**, **[VENDOR DOC]**, or **[ESTIMATE]**. Never treat cloud price calculators as measured runtime spend without live billing exports.

## 1. Local AI Processing & Gateway Cost Control (`[MEASURED]`)
- **Local Grounded Synthesis & Classification (`Mode A / B / C`):** **`$0.00`** per investigation across 40-case holdout benchmark (`ai_evaluation.py` + `ai_providers.py` fallback).
- **Remote Cloud LLM Token Minimization:** `redact_for_ai` + incident summary extraction ensures raw logs (`~280–350 B` x thousands of rows) NEVER reach paid LLMs wholesale; `AIResponseCacheModel` eliminates duplicate prompt calls (`$0.00` on cache hit), and `AIUsageMetricModel` logs exact token consumption per tenant.

## 2. Network & Storage Footprint Savings (`[MEASURED]` & `[ESTIMATE]`)
- **Forwarder Gzip Bandwidth Reduction (`[MEASURED]`):** Batch payloads shrink **`83.6%–96.9%`** on repetitive log batches (`283.7 KB` -> `17.3 KB` for 1,000 SSH events).
- **Conservative Daily Bandwidth Estimate (`[ESTIMATE]` at `75%` average gzip ratio):** A `10 EPS` host emitting ~`242 MB/day` uncompressed consumes ~`60.5 MB/day` (`~1.81 GB/month`), reducing cellular/branch/cloud egress charges correspondingly.
- **Storage Equation (`[ESTIMATE]`):** `100 EPS * 335 B * 86400 / 1e9 = 2.89 GB/day` raw (`~260 GB` raw 90-day -> `~35–45 GB` compressed Lucene/gzip archival).

## 3. Infrastructure TCO Comparison Factors (`[VENDOR DOC]` vs `[ESTIMATE]`)
- **CyberShark Profile B Pilot (`100` endpoints, single 8 vCPU / 16 GB RAM host):** Consolidates SIEM ingestion, IR case tracking, DFIR vault, SOAR orchestration, internal SOC chat, and MCP gateway on one stack (`Docker Compose` or bare metal) with zero separate SOAR/Case/UBA license tiers.
- **Splunk ES Comparison (`[VENDOR DOC]`):** Minimum official hardware begins at `32 vCPU / 32 GB RAM` Search Head + `32 vCPU / 32 GB RAM` Indexer plus GB/day license, separate Splunk SOAR entitlement, and third-party chat integration.
- **Microsoft Sentinel Comparison (`[VENDOR DOC]`):** Eliminates VM maintenance via Azure SaaS, but bills dynamically per GB ingested (`100+ GB/day` commitment tiers), per GB/month retention past `90 days`, per Log Analytics Basic scan, per Logic Apps SOAR execution, and per Security Copilot SCU.
- **Wazuh Comparison (`[VENDOR DOC]`):** Apache 2.0 $0 licensing with similar `8 vCPU / 16 GB RAM` server footprint for `51–100` agents, but requires additional compute, maintenance, or external platforms (`TheHive`, `Shuffle`, Slack/Teams) to achieve CyberShark's native case lifecycle, DFIR SHA-256 vault, DAG approval gates, and audit chain.
