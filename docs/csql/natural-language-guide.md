# CSQL Natural-Language Query Planner Guide

`NaturalLanguageSearchEngine` (`backend/engine/nl_search.py`) resolves hosts and users dynamically from `EventStore._indexes` (zero hardcoded hostnames or usernames), extracts IPv4, severity, and time windows, executes against tenant-isolated stored events, and grounds every result in actual `event_id`s without artificial confidence scores.
