# Severity Mapping (single source of truth: `backend/engine/severity_map.py`)

| Canonical | Splunk ES severity | Sentinel | Wazuh level (representative / band) | Syslog (RFC 5424) | CVSS v4.0 band |
|---|---|---|---|---|---|
| info | informational | Informational | 3 / 0-3 | 6 | 0.0 |
| low | low | Low | 3 / 0-3 | 5 | 0.1-3.9 |
| medium | medium | Medium | 6 / 4-7 | 4 | 4.0-6.9 |
| high | high | High | 10 / 8-11 | 3 | 7.0-8.9 |
| critical | critical | High (Sentinel has no Critical) | 13 / 12-15 | 2 | 9.0-10.0 |

* Splunk **urgency** = f(severity, asset priority) via `splunk_urgency()`; modelled on the ES default matrix and tested for monotonicity only. Verify against your ES version.
* Wazuh bands are pinned to the CSQL engine by a unit test, so the two cannot drift apart.
* CERT-In: `certin_report_deadline(noticed_at)` = noticed + 6 h (Directions of 28 Apr 2022). Each rule in `docs/RULES_CATALOG.md` carries an advisory Annexure I category and a "6-hour candidate" flag; an analyst must confirm the incident is actually reportable.
