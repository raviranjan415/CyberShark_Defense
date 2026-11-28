# CyberShark Forwarder — Troubleshooting & Collection Policy Guide

- **Enrollment Rejected (403):** Token expired or already consumed. Generate a fresh one-time token via `POST /api/v1/forwarders/onboarding/package`.
- **Security Channel Access Denied (Windows):** Run the forwarder service under `LocalSystem` or add the service account to `Event Log Readers`. Errors are reported honestly in `collectionErrors` during heartbeat.
- **Unavailable System Metrics:** If `psutil` fails, `SystemCollector` returns `status="unavailable"` with the exact error instead of fabricating numbers.
- **Policies:** `basic`, `auth`, `advanced_edr`, `server_security`, `custom`.
