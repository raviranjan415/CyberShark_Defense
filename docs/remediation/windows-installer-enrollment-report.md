# CyberShark Forwarder Enrollment & Windows Installer Remediation Report

## 1. Root-Cause Report
1. **Unresolvable Placeholder Domain (`get.cybershark.defense`)**: `backend/api/routers/forwarders.py` hardcoded `https://get.cybershark.defense/install.ps1` and `https://get.cybershark.defense/install.sh`. That domain has no DNS record or hosting server.
2. **Missing PowerShell Function (`Initialize-CyberSharkForwarder`)**: The generated command invoked `iwr ... | iex; Initialize-CyberSharkForwarder -Token ...`, but no PowerShell function named `Initialize-CyberSharkForwarder` existed anywhere in the repository.
3. **Ephemeral In-Memory Tokens & Relative State Path**: Enrollment tokens were stored only in an in-memory `set()` without expiry/replay/revocation persistence, and `install.ps1` did not isolate `STATE_FILE` inside `$InstallDir\buffer`.

## 2. Architecture & Implementation Summary
- **Configurable Installer & Server URLs (`backend/config.py`, `backend/api/routers/forwarders.py`)**:
  - Added `CYBERSHARK_DEPLOYMENT_PROFILE` (`local`, `development`, `lan`, `staging`, `production`), `CYBERSHARK_PUBLIC_SERVER_URL`, `CYBERSHARK_INSTALLER_BASE_URL`, and `CYBERSHARK_FORWARDER_VERSION`.
  - Added `verify_installer_configuration()` checking URL validity, placeholder rejection, HTTPS enforcement in `production` profile, DNS resolution (`socket.getaddrinfo`), and script/package availability (`GET /api/v1/forwarders/installer/status`).
- **Real Forwarder Package & OS Installers**:
  - Added `GET /api/v1/forwarders/package/cybershark-forwarder.zip` and `.sha256`, plus `GET /api/v1/forwarders/install/windows.ps1` (`deploy/installers/install.ps1`) and `GET /api/v1/forwarders/install/linux.sh` (`deploy/installers/install.sh`).
  - `install.ps1` explicitly downloads the zip + `.sha256` via `Invoke-WebRequest`, verifies SHA-256 via `Get-FileHash`, supports optional Authenticode signer verification, extracts only CyberShark files, passes the one-time token via `ENROLLMENT_TOKEN` env var (never logged), persists `forwarder_state.json` inside `buffer/`, optionally registers a least-privilege Windows Scheduled Task, and supports `-Uninstall`. Never uses `iwr | iex` and never alters Defender/Firewall/ExecutionPolicy.
- **Database-Backed Single-Use Enrollment Tokens (`EnrollmentTokenModel`)**:
  - Added `EnrollmentTokenModel` in `backend/database/models.py` storing SHA-256 `token_hash`, `org_id`, `expires_at`, `used_at`, `revoked_at`, and `used_by_forwarder_id`, with `GET /api/v1/forwarders/tokens` and `POST /api/v1/forwarders/tokens/{id}/revoke`.
- **Frontend Enrollment Modal & Troubleshooting (`src/pages/forwarders/ForwardersManagementPage.tsx`)**:
  - Displays `installerStatus` (`INSTALLER_AVAILABLE` / `INSTALLER_UNAVAILABLE` / `SERVER_UNREACHABLE`), `serverUrl`, OS/architecture, forwarder version, token expiry, `packageSha256`, download links, copyable explicit-download commands, verification steps, and an 11-check Troubleshooting Guide.

## 3. Windows 11 Verification Evidence & Remaining Limitations
- **Fresh PowerShell E2E Test (`test_windows_install_ps1_checksum_mismatch_and_fresh_powershell_e2e`)**: Executed `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File install.ps1` on Windows 10/11 (`x64`) against a live `uvicorn` server on `127.0.0.1`: verified SHA-256 mismatch rejection, valid download + SHA-256 verification, forwarder extraction, enrollment, `forwarder_state.json` persistence, and real Windows Event Log collection.
- **Limitations**:
  - Authenticode code signing requires an enterprise/public code-signing certificate supplied at release time (`-ExpectedSigner`).
  - Windows installation was verified live on Windows; Linux `install.sh` was syntax-authored and API-served, and requires a Linux host/VM for `systemd` runtime verification.
