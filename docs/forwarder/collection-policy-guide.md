# CyberShark Forwarder — Collection Policy & Printable Customer Onboarding Guide

| Profile | Windows Channels | Linux Sources | Recommended For |
| :--- | :--- | :--- | :--- |
| `basic` | `System`, `Application` | `/var/log/syslog` | Standard workstations |
| `auth` | `Security`, `System` | `/var/log/auth.log`, `/var/log/secure` | Identity & bastion hosts |
| `advanced_edr` | `Security`, `System`, `PowerShell/Operational`, `Sysmon/Operational` | `auth.log`, `audit.log`, `syslog` | High-value endpoints |
| `server_security` | `Security`, `System`, `Application`, `Defender/Operational` | `auth.log`, `secure`, `audit.log`, `kern.log` | Production servers |

**Checklist:** `[ ] OS Selected` $\rightarrow$ `[ ] Package Generated` $\rightarrow$ `[ ] Service Started` $\rightarrow$ `[ ] Connection Tested` $\rightarrow$ `[ ] First Events Verified`.
