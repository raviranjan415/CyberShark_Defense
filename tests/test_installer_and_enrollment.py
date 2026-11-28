import datetime
import hashlib
import os
import socket
import subprocess
import sys
import time
import uuid
import zipfile
from unittest.mock import patch

from fastapi.testclient import TestClient
from backend.main import app
from backend.config import settings
from backend.database.session import SessionLocal
from backend.database.models import EnrollmentTokenModel, ForwarderModel

client = TestClient(app)


def _admin_headers():
    r = client.post("/api/v1/auth/login", json={"identifier": "CSDSADMIN_1011", "password": "@Lpucap1970"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_installer_url_validation_and_package_endpoints():
    """Tests 1-4: Valid URL, invalid/placeholder URL, unresolvable DNS, and real package + SHA256 endpoints."""
    hdrs = _admin_headers()

    # 1. Valid installer URL & status
    st = client.get("/api/v1/forwarders/installer/status", headers=hdrs)
    assert st.status_code == 200
    data = st.json()
    assert data["installerStatus"] == "INSTALLER_AVAILABLE"
    assert "get.cybershark.defense" not in data["windowsInstallerUrl"]
    assert data["packageSha256"] and len(data["packageSha256"]) == 64

    # 2. Placeholder / invalid installer URL rejected
    prev_url = settings.INSTALLER_BASE_URL
    try:
        settings.INSTALLER_BASE_URL = "https://get.cybershark.defense"
        bad = client.get("/api/v1/forwarders/installer/status", headers=hdrs).json()
        assert bad["installerStatus"] in ("INVALID_CONFIGURATION", "INSTALLER_UNAVAILABLE")

        gen = client.post("/api/v1/forwarders/generate-token", headers=hdrs).json()
        assert gen["installerStatus"] in ("INVALID_CONFIGURATION", "INSTALLER_UNAVAILABLE")
        assert gen["installCommandWindows"] is None
        assert gen["installCommandLinux"] is None

        # 3. Unresolvable DNS hostname
        settings.INSTALLER_BASE_URL = "https://nonexistent-host-xyz-9999.invalid"
        with patch("backend.api.routers.forwarders.socket.getaddrinfo", side_effect=socket.gaierror("DNS failed")):
            dns_res = client.get("/api/v1/forwarders/installer/status", headers=hdrs).json()
            assert dns_res["installerStatus"] == "SERVER_UNREACHABLE"
    finally:
        settings.INSTALLER_BASE_URL = prev_url

    # 4. Real ZIP package, SHA-256 manifest, install.ps1, and install.sh endpoints
    pkg_resp = client.get("/api/v1/forwarders/package/cybershark-forwarder.zip")
    assert pkg_resp.status_code == 200
    actual_sha = hashlib.sha256(pkg_resp.content).hexdigest().upper()
    sha_resp = client.get("/api/v1/forwarders/package/cybershark-forwarder.zip.sha256")
    assert sha_resp.status_code == 200
    assert actual_sha in sha_resp.text

    ps_resp = client.get("/api/v1/forwarders/install/windows.ps1")
    assert ps_resp.status_code == 200
    assert "Get-FileHash" in ps_resp.text
    assert "Initialize-CyberSharkForwarder" not in ps_resp.text
    assert "| iex" not in ps_resp.text

    sh_resp = client.get("/api/v1/forwarders/install/linux.sh")
    assert sh_resp.status_code == 200
    assert "sha256sum" in sh_resp.text


def test_enrollment_token_lifecycle_expiry_replay_and_revocation():
    """Tests 7-10 & 14: Expired, reused, invalid, revoked tokens, and successful single-use enrollment."""
    hdrs = _admin_headers()

    # Issue token and verify command has no placeholder domain or iwr|iex
    tok_resp = client.post("/api/v1/forwarders/generate-token", headers=hdrs)
    assert tok_resp.status_code == 200
    t1 = tok_resp.json()
    assert t1["installerStatus"] == "INSTALLER_AVAILABLE"
    assert "Invoke-WebRequest" in t1["installCommandWindows"]
    assert "get.cybershark.defense" not in t1["installCommandWindows"]

    # 9. Invalid token -> 403
    assert client.post(
        "/api/v1/forwarders/enroll",
        json={"enrollmentToken": "CSDS-ENROLL-INVALID000", "hostname": "H1", "ipAddress": "10.0.0.1", "osType": "Windows"},
    ).status_code == 403

    # 10. Successful enrollment consumes token
    e_ok = client.post(
        "/api/v1/forwarders/enroll",
        json={"enrollmentToken": t1["enrollmentToken"], "hostname": "WIN11-REAL-01", "ipAddress": "10.0.0.2", "osType": "Windows 11"},
    )
    assert e_ok.status_code == 200
    fwd_id = e_ok.json()["forwarderId"]

    # 8. Reused token -> 403
    e_replay = client.post(
        "/api/v1/forwarders/enroll",
        json={"enrollmentToken": t1["enrollmentToken"], "hostname": "WIN11-REPLAY", "ipAddress": "10.0.0.3", "osType": "Windows 11"},
    )
    assert e_replay.status_code == 403
    assert "already been used" in e_replay.json()["detail"].lower()

    # 7. Expired token -> 403
    t2 = client.post("/api/v1/forwarders/generate-token", headers=hdrs).json()
    db = SessionLocal()
    try:
        row = db.query(EnrollmentTokenModel).filter(EnrollmentTokenModel.id == t2["tokenId"]).first()
        row.expires_at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
        db.commit()
    finally:
        db.close()
    e_exp = client.post(
        "/api/v1/forwarders/enroll",
        json={"enrollmentToken": t2["enrollmentToken"], "hostname": "WIN11-EXP", "ipAddress": "10.0.0.4", "osType": "Windows"},
    )
    assert e_exp.status_code == 403
    assert "expired" in e_exp.json()["detail"].lower()

    # Revoked token -> 403
    t3 = client.post("/api/v1/forwarders/generate-token", headers=hdrs).json()
    assert client.post(f"/api/v1/forwarders/tokens/{t3['tokenId']}/revoke", headers=hdrs).status_code == 200
    assert client.post(
        "/api/v1/forwarders/enroll",
        json={"enrollmentToken": t3["enrollmentToken"], "hostname": "WIN11-REV", "ipAddress": "10.0.0.5", "osType": "Windows"},
    ).status_code == 403

    # 14. Revoked device cannot send heartbeat or events
    assert client.post(f"/api/v1/forwarders/{fwd_id}/revoke", headers=hdrs).status_code == 200
    assert client.post(
        f"/api/v1/forwarders/{fwd_id}/events",
        headers={"Authorization": f"Bearer {e_ok.json()['secretToken']}"},
        json={"events": [{"rawLog": "blocked"}]},
    ).status_code == 403


def test_windows_install_ps1_checksum_mismatch_and_fresh_powershell_e2e(tmp_path):
    """Tests 5, 6, 11-13, 15: Checksum mismatch rejection + real fresh PowerShell installation against live local server."""
    if os.name != "nt":
        return

    # 1. Start a live local uvicorn server on a free port using the isolated test DB
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    base_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env["DATABASE_URL"] = "sqlite:///./test_cybershark.db"
    env["CYBERSHARK_EVENTS_PATH"] = "./data/test_events.jsonl"
    env["CYBERSHARK_PUBLIC_SERVER_URL"] = base_url
    env["CYBERSHARK_INSTALLER_BASE_URL"] = base_url

    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(port)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        # Wait for server to listen
        ready = False
        for _ in range(30):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    ready = True
                    break
            except OSError:
                time.sleep(0.3)
        assert ready, "Ephemeral uvicorn server failed to start"

        import httpx
        login = httpx.post(f"{base_url}/api/v1/auth/login", json={"identifier": "CSDSADMIN_1011", "password": "@Lpucap1970"}, timeout=5)
        assert login.status_code == 200
        hdrs = {"Authorization": f"Bearer {login.json()['token']}"}

        tok_data = httpx.post(f"{base_url}/api/v1/forwarders/generate-token", headers=hdrs, timeout=5).json()
        token_val = tok_data["enrollmentToken"]
        ps_script_path = tmp_path / "install.ps1"
        ps_script_path.write_text(
            httpx.get(f"{base_url}/api/v1/forwarders/install/windows.ps1", timeout=5).text,
            encoding="utf-8",
        )

        ps_env = os.environ.copy()
        ps_env["PATH"] = os.path.dirname(sys.executable) + os.pathsep + ps_env.get("PATH", "")

        # 5. Invalid package checksum must fail cleanly
        bad_ps = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(ps_script_path),
                "-Server", base_url,
                "-InstallerBaseUrl", base_url,
                "-Token", token_val,
                "-ExpectedSha256", "0" * 64,
                "-InstallDir", str(tmp_path / "bad_install"),
                "-SkipServiceStart",
            ],
            capture_output=True,
            text=True,
            env=ps_env,
            timeout=30,
        )
        assert bad_ps.returncode != 0
        assert "SHA-256 verification failed" in (bad_ps.stdout + bad_ps.stderr)

        # Verify invalid/missing -PythonPath fails cleanly with clear diagnostic
        no_py = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(ps_script_path),
                "-Server", base_url,
                "-Token", token_val,
                "-PythonPath", str(tmp_path / "nonexistent_python.exe"),
                "-InstallDir", str(tmp_path / "nopy_install"),
                "-SkipServiceStart",
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert no_py.returncode != 0
        assert "not found" in (no_py.stdout + no_py.stderr).lower()

        # 15. Real fresh PowerShell session installation using system Python (where httpx is missing -> isolated venv created & pinned deps installed!)
        install_dir = tmp_path / "CyberSharkWinInstall"
        sys_py_env = os.environ.copy()
        ok_ps = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(ps_script_path),
                "-Server", base_url,
                "-InstallerBaseUrl", base_url,
                "-Token", token_val,
                "-InstallDir", str(install_dir),
                "-SkipServiceStart",
            ],
            capture_output=True,
            text=True,
            env=sys_py_env,
            timeout=120,
        )
        assert ok_ps.returncode == 0, f"STDOUT:\n{ok_ps.stdout}\nSTDERR:\n{ok_ps.stderr}"
        assert "SHA-256 package integrity verified" in ok_ps.stdout
        assert "Verified isolated forwarder dependencies" in ok_ps.stdout
        assert "SUCCEEDED" in ok_ps.stdout
        assert (install_dir / "cybershark_forwarder" / "forwarder.py").exists()
        assert (install_dir / "venv" / "Scripts" / "python.exe").exists()
        install_log = (install_dir / "logs" / "install.log").read_text(encoding="utf-8")
        assert token_val not in install_log, "Enrollment token must never be logged in plaintext"

        # Verify device is registered & token cannot be replayed
        fwds = httpx.get(f"{base_url}/api/v1/forwarders", headers=hdrs, timeout=5).json()
        assert any(f["status"] in ("CONNECTED", "ENROLLED", "TELEMETRY_ACTIVE") for f in fwds), f"fwds={fwds}\nstdout={ok_ps.stdout}\nstderr={ok_ps.stderr}"

        # Section E Steps 9-13: Verify real Windows telemetry in /api/v1/events, revoke device, confirm 403 rejection
        health_ep = httpx.get(f"{base_url}/health", timeout=5)
        assert health_ep.status_code == 200 and health_ep.json()["status"] == "healthy"

        evs_resp = httpx.get(f"{base_url}/api/v1/events?sourceType=ENDPOINT_FORWARDER&limit=10", headers=hdrs, timeout=5)
        assert evs_resp.status_code == 200
        assert evs_resp.json()["total"] >= 1, "Real Windows Event Log telemetry must reach /api/v1/events"

        enrolled_fwd = next(f for f in fwds if f["status"] in ("CONNECTED", "ENROLLED", "TELEMETRY_ACTIVE"))
        assert enrolled_fwd["lastHeartbeat"] is not None

        # Revoke the enrolled device and verify subsequent telemetry is rejected with 403
        rev = httpx.post(f"{base_url}/api/v1/forwarders/{enrolled_fwd['id']}/revoke", headers=hdrs, timeout=5)
        assert rev.status_code == 200
        import json as _json
        state_data = _json.loads((install_dir / "buffer" / "forwarder_state.json").read_text(encoding="utf-8"))
        rej = httpx.post(
            f"{base_url}/api/v1/forwarders/{enrolled_fwd['id']}/events",
            headers={"Authorization": f"Bearer {state_data['secret_token']}"},
            json={"events": [{"rawLog": "post-revoke telemetry"}]},
            timeout=5,
        )
        assert rej.status_code == 403

        # Safe -Uninstall removes install_dir cleanly
        uninst = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(ps_script_path),
                "-InstallDir", str(install_dir),
                "-Uninstall",
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert uninst.returncode == 0
        assert not install_dir.exists()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
