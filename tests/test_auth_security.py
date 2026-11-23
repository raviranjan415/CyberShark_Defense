import pytest
from fastapi.testclient import TestClient
from backend.main import app
from backend.api.deps import hash_password, verify_password, create_access_token, rate_limit_lock, LOGIN_ATTEMPTS, LOCKED_IPS

client = TestClient(app)

def test_argon2id_password_hashing():
    pw = "SuperSecretSecureP@ss2026!"
    hashed = hash_password(pw)
    assert hashed.startswith("$argon2id$")
    assert verify_password(pw, hashed) is True
    assert verify_password("WrongPassword123!", hashed) is False

def test_generic_auth_errors():
    # Non-existent user
    resp1 = client.post("/api/v1/auth/login", json={
        "email": "nonexistent.user.999@cybershark.defense",
        "password": "SomeRandomPassword123!",
    })
    assert resp1.status_code == 401
    assert resp1.json()["detail"] == "Invalid credentials"

    # Existing user, wrong password
    resp2 = client.post("/api/v1/auth/login", json={
        "email": "CSDSADMIN_1011",
        "password": "IncorrectPassword999!",
    })
    assert resp2.status_code == 401
    assert resp2.json()["detail"] == "Invalid credentials"

def test_login_rate_limiting():
    # Reset test lock state
    with rate_limit_lock:
        LOGIN_ATTEMPTS.clear()
        LOCKED_IPS.clear()

    # Trigger 5 failed attempts
    for _ in range(5):
        client.post("/api/v1/auth/login", json={
            "email": "test.bruteforce@cybershark.defense",
            "password": "WrongPassword!",
        })

    # 6th attempt must be rejected with 429 Too Many Requests
    resp = client.post("/api/v1/auth/login", json={
        "email": "test.bruteforce@cybershark.defense",
        "password": "WrongPassword!",
    })
    assert resp.status_code == 429
    assert "locked out" in resp.json()["detail"].lower()

    # Reset for subsequent tests
    with rate_limit_lock:
        LOGIN_ATTEMPTS.clear()
        LOCKED_IPS.clear()

def test_session_revocation():
    # Login as CSDSADMIN_1011
    resp = client.post("/api/v1/auth/login", json={
        "email": "CSDSADMIN_1011",
        "password": "@Lpucap1970",
    })
    assert resp.status_code == 200
    token = resp.json()["token"]

    # Verify token works for /auth/me
    headers = {"Authorization": f"Bearer {token}"}
    me_resp = client.get("/api/v1/auth/me", headers=headers)
    assert me_resp.status_code == 200
    assert me_resp.json()["id"] == "CSDSADMIN_1011"

    # Logout and revoke token
    logout_resp = client.post("/api/v1/auth/logout", headers=headers)
    assert logout_resp.status_code == 200

    # Token must now be rejected
    rejected_resp = client.get("/api/v1/auth/me", headers=headers)
    assert rejected_resp.status_code == 401
    assert "revoked" in rejected_resp.json()["detail"].lower()

def test_security_headers_present():
    resp = client.get("/health")
    assert resp.status_code == 200
    headers = resp.headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["x-xss-protection"] == "1; mode=block"
    assert "strict-transport-security" in headers

def test_rbac_user_management_protection():
    # Create an employee token (no MANAGE_USERS permission)
    employee_token = create_access_token({"sub": "CSDSEMPLOYEE_1016", "email": "alex.rivera@cybershark.defense", "role": "EMPLOYEE"})
    headers = {"Authorization": f"Bearer {employee_token}"}

    resp = client.get("/api/v1/users", headers=headers)
    assert resp.status_code == 403
    assert "insufficient" in resp.json()["detail"].lower() or "forbidden" in resp.json()["detail"].lower() or "not permitted" in resp.json()["detail"].lower()

def test_user_id_dual_login():
    # 1. Login with standardized User ID
    resp_id = client.post("/api/v1/auth/login", json={
        "email": "CSDSADMIN_1011",
        "password": "@Lpucap1970",
    })
    assert resp_id.status_code == 200
    assert resp_id.json()["user"]["id"] == "CSDSADMIN_1011"
    assert resp_id.json()["user"]["role"] == "SUPER_ADMIN"

    # 2. Login with email
    resp_email = client.post("/api/v1/auth/login", json={
        "email": "admin@cybershark.defense",
        "password": "@Lpucap1970",
    })
    assert resp_email.status_code == 200
    assert resp_email.json()["user"]["id"] == "CSDSADMIN_1011"

    # 3. Case-insensitive user ID login
    resp_case = client.post("/api/v1/auth/login", json={
        "email": "csdsadmin_1011",
        "password": "@Lpucap1970",
    })
    assert resp_case.status_code == 200

def test_admin_exclusive_user_management_powers():
    # 1. Login as Admin
    admin_resp = client.post("/api/v1/auth/login", json={
        "email": "CSDSADMIN_1011",
        "password": "@Lpucap1970",
    })
    assert admin_resp.status_code == 200
    admin_token = admin_resp.json()["token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Admin updates CSDSL1_1014 department and name
    patch_resp = client.patch("/api/v1/users/CSDSL1_1014", json={
        "name": "Devon Miles - Certified Triage",
        "department": "Global Tier-1 SOC",
    }, headers=admin_headers)
    assert patch_resp.status_code == 200
    assert patch_resp.json()["name"] == "Devon Miles - Certified Triage"

    # 2. Login as L1 Analyst
    l1_resp = client.post("/api/v1/auth/login", json={
        "email": "CSDSL1_1014",
        "password": "@Lpucap1970",
    })
    assert l1_resp.status_code == 200
    l1_token = l1_resp.json()["token"]
    l1_headers = {"Authorization": f"Bearer {l1_token}"}

    # L1 Analyst attempts to modify another user -> MUST BE REJECTED 403
    forbidden_resp = client.patch("/api/v1/users/CSDSADMIN_1011", json={
        "name": "Hacked Admin",
    }, headers=l1_headers)
    assert forbidden_resp.status_code == 403
