# CyberShark Defense — Endpoint Agent (Fluent Bit + CyberShark Forwarder)

## Supported Sources
- **Linux**: `/var/log/auth.log`, `/var/log/secure`, `/var/log/syslog`, `/var/log/messages`, and `systemd` journal via Fluent Bit (`agent/fluent-bit/fluent-bit.conf`) or `LinuxSystemCollector`.
- **Windows**: `Security`, `System`, and `Application` Event Logs via Fluent Bit `winlog` input (`agent/fluent-bit/windows-input.conf`) or native Win32 `wevtapi.dll` (`WindowsEventLogCollector`).

## Security Controls
- One-time, org-bound, expiring enrollment token (`POST /api/v1/agents/enroll`) exchanged for a device-specific Bearer token (`FWD_SEC_*`).
- TLS certificate verification enabled (`tls.verify On`).
- Filesystem-backed buffering during receiver outages with bounded memory and exponential retry backoff.
- Zero remote command execution from the backend.
- Explicit download and SHA-256 verification installers (never `curl | bash` or `iwr | iex`).
