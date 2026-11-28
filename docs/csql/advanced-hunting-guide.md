# CSQL Advanced Hunting Guide

- **Lateral Movement Distinct Host Count:** `search eventType="User Logon" AND exists(sourceIp) | stats dc(host) as hosts_touched by user | sort -hosts_touched`
- **Encoded PowerShell Hunting:** `search rawLog regex "powershell.*(-enc|downloadstring)" AND NOT rawLog contains "Get-WinEvent" | table timestamp, host, user, rawLog`
- **Lookup Enrichment:** `search severity="critical" | lookup severity_priority severity`
