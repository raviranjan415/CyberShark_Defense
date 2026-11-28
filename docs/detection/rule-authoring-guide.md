# CyberShark Detection — Rule Authoring Guide

Every rule in `DetectionRuleModel` includes: unique ID, version, name, description, author, `ruleType` (`CSQL`, `SIGMA`, `THRESHOLD`, `BEHAVIORAL`), logic, schedule, severity, ATT&CK mapping (`techniqueId`, `mitreTactics`), false-positive guidance, investigation steps, and suppression/deduplication keys. Newly created rules initialize with `precision_score=None, recall_score=None, true_positives=0, false_positives=0` (never fabricated 95% defaults).
