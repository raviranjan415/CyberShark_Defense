"""Role-by-role access matrix + brute-force lockout verification (all seeded roles)."""
import pytest
from fastapi.testclient import TestClient
from backend.main import app
from backend.api import deps
from backend.database.session import SessionLocal
from backend.database.models import UserModel

PW = "@Lpucap1970"
ROLES = {  # role -> seeded user id
    "SUPER_ADMIN": "CSDSADMIN_1011", "L3_ANALYST": "CSDSL3_1012", "L1_ANALYST": "CSDSL1_1014",
    "AUDITOR": "CSDSAUDITOR_1015", "EMPLOYEE": "CSDSEMPLOYEE_1016",
}
SECURITY_DATA = ["/api/v1/alerts", "/api/v1/threats", "/api/v1/vulnerabilities", "/api/v1/connectors",
                 "/api/v1/detections/rules", "/api/v1/dfir/jobs", "/api/v1/evidence", "/api/v1/soar/playbooks"]
client = TestClient(app)


def _hdr(uid):
    r = client.post("/api/v1/auth/login", json={"identifier": uid, "password": PW})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


@pytest.mark.parametrize("path", SECURITY_DATA)
def test_employee_cannot_read_security_data(path):
    assert client.get(path, headers=_hdr(ROLES["EMPLOYEE"])).status_code == 403, path


@pytest.mark.parametrize("path", SECURITY_DATA)
def test_unauthenticated_is_rejected(path):
    assert client.get(path).status_code in (401, 403), path


@pytest.mark.parametrize("role", ["SUPER_ADMIN", "L3_ANALYST", "L1_ANALYST", "AUDITOR"])
def test_authorised_roles_can_read_alerts(role):
    assert client.get("/api/v1/alerts", headers=_hdr(ROLES[role])).status_code == 200


def test_privilege_boundaries():
    l1, aud, adm = _hdr(ROLES["L1_ANALYST"]), _hdr(ROLES["AUDITOR"]), _hdr(ROLES["SUPER_ADMIN"])
    assert client.get("/api/v1/users", headers=l1).status_code == 403          # analysts cannot list users
    assert client.get("/api/v1/audit", headers=l1).status_code == 403          # L1 has no VIEW_AUDIT
    assert client.get("/api/v1/audit", headers=aud).status_code == 200         # auditor can
    assert client.get("/api/v1/users", headers=aud).status_code == 403         # auditor is read-only, no IAM
    assert client.get("/api/v1/users", headers=adm).status_code == 200


def test_search_requires_search_permission():
    assert client.get("/api/v1/search", headers=_hdr(ROLES["EMPLOYEE"])).status_code == 403
    assert client.get("/api/v1/search", headers=_hdr(ROLES["L1_ANALYST"])).status_code == 200


def _reset_user(uid):
    db = SessionLocal()
    u = db.query(UserModel).filter(UserModel.id == uid).first()
    u.failed_login_attempts, u.locked_until = 0, None
    db.commit(); db.close()


def test_account_lockout_after_five_wrong_passwords_then_correct_password_still_blocked():
    uid = ROLES["L1_ANALYST"]
    deps.LOGIN_ATTEMPTS.clear(); deps.LOCKED_IPS.clear()
    try:
        codes = []
        for _ in range(5):
            codes.append(client.post("/api/v1/auth/login", json={"identifier": uid, "password": "wrong-password"}).status_code)
            deps.LOCKED_IPS.clear()  # isolate per-ACCOUNT lockout from per-IP lockout
        assert all(c == 401 for c in codes), codes
        locked = client.post("/api/v1/auth/login", json={"identifier": uid, "password": PW})
        assert locked.status_code in (423, 429, 403), locked.text   # correct password must NOT bypass the lock
        assert "locked" in locked.text.lower()
        db = SessionLocal(); u = db.query(UserModel).filter(UserModel.id == uid).first()
        assert u.locked_until is not None and u.failed_login_attempts >= 5
        from backend.database.models import LoginAttemptModel
        n = db.query(LoginAttemptModel).filter(LoginAttemptModel.identifier == uid, LoginAttemptModel.status.in_(["FAILED", "LOCKED_OUT"])).count()
        assert n >= 5, f"failed logins must be persisted for SIEM/audit visibility (found {n})"
        db.close()
    finally:
        _reset_user(uid); deps.LOGIN_ATTEMPTS.clear(); deps.LOCKED_IPS.clear()


def test_ip_level_rate_limit_blocks_after_five_failures():
    deps.LOGIN_ATTEMPTS.clear(); deps.LOCKED_IPS.clear()
    try:
        for i in range(5):
            client.post("/api/v1/auth/login", json={"identifier": f"nobody{i}", "password": "x"})
        r = client.post("/api/v1/auth/login", json={"identifier": ROLES["AUDITOR"], "password": PW})
        assert r.status_code == 429
    finally:
        deps.LOGIN_ATTEMPTS.clear(); deps.LOCKED_IPS.clear()
        for uid in ROLES.values():
            _reset_user(uid)


WRITE_ROUTES = [("POST", "/api/v1/assets"), ("DELETE", "/api/v1/assets/x"), ("PATCH", "/api/v1/assets/x"),
                ("POST", "/api/v1/evidence"), ("POST", "/api/v1/evidence/x/legal-hold"), ("POST", "/api/v1/evidence/x/transfer"),
                ("POST", "/api/v1/investigations"), ("PUT", "/api/v1/investigations/x"), ("POST", "/api/v1/dfir/jobs"),
                ("POST", "/api/v1/mitre/mappings"), ("PATCH", "/api/v1/vulnerabilities/x/status"), ("POST", "/api/v1/soar/evidence-before-action")]


@pytest.mark.parametrize("role", ["AUDITOR", "EMPLOYEE"])
@pytest.mark.parametrize("method,path", WRITE_ROUTES)
def test_read_only_roles_cannot_modify_security_data(role, method, path):
    r = client.request(method, path, headers=_hdr(ROLES[role]), json={})
    assert r.status_code == 403, f"{role} {method} {path} -> {r.status_code}"


def test_auditor_keeps_read_style_posts():
    h = _hdr(ROLES["AUDITOR"])
    assert client.post("/api/v1/detection-engine/ueba/analyze", headers=h).status_code == 200
    assert client.post("/api/v1/logs/search", headers=h, json={}).status_code != 403
