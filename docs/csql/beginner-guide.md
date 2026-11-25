# CSQL Beginner Guide

1. **Simple Filter:** `search severity="high" host="DESKTOP-001"`
2. **Boolean OR & Grouping:** `search (severity="critical" OR severity="high") AND NOT source="Info"`
3. **Top Attacking IPs:** `search eventType contains "fail" | stats count by sourceIp | sort -count | head 10`
