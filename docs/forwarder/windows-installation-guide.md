# CyberShark Forwarder — Windows Installation Guide

- **Collector:** `WindowsEventLogCollector` (`cybershark_forwarder/collectors/windows_event_collector.py`)
- **Supported Channels:** `System`, `Application`, `Security` (requires Administrator/Event Log Readers), `Microsoft-Windows-PowerShell/Operational`, `Microsoft-Windows-Sysmon/Operational`, `Microsoft-Windows-Windows Defender/Operational`.
- **Bookmarks:** `RecordId` persisted in `./forwarder_buffer/win_bookmarks.json` to prevent event loss or duplication.
- **Service Setup:** `sc.exe create CyberSharkForwarder binPath= "python -m cybershark_forwarder.forwarder"`
