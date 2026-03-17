import requests
import json

BASE_URL = "http://127.0.0.1:5000"
findings = []


def log_finding(vuln, severity, detail, evidence):
    findings.append({
        "vulnerability": vuln,
        "severity": severity,
        "detail": detail,
        "evidence": str(evidence)
    })
    print(f"\n  ⚠ [{severity}] {vuln}")
    print(f"    Detail   : {detail}")
    print(f"    Evidence : {evidence}")


def get_token(username, password):
    r = requests.post(f"{BASE_URL}/api/login",
                      json={"username": username, "password": password})
    if r.status_code == 200:
        return r.json().get("token")
    return None


# -------------------------
# Test 1 — IDOR
# Login as alice (user_id=2)
# Try to access bob (user_id=3) and admin (user_id=1)
# -------------------------
def test_idor():
    print("\n[*] Testing IDOR...")
    token = get_token("alice", "alice123")
    if not token:
        print("  ✗ Could not get token")
        return

    headers = {"Authorization": f"Bearer {token}"}

    # Alice should only access her own profile (id=2)
    for uid in [1, 3]:
        r = requests.get(f"{BASE_URL}/api/user/{uid}", headers=headers)
        if r.status_code == 200:
            data = r.json()
            log_finding(
                vuln="IDOR - Broken Object Level Authorization",
                severity="CRITICAL",
                detail=f"Alice (user_id=2) accessed user_id={uid} without authorization",
                evidence=f"GET /api/user/{uid} → {data.get('email')} SSN:{data.get('ssn')}"
            )


# -------------------------
# Test 2 — Broken Authentication
# Check if deleted/invalid token still works
# Check if any token works on sensitive endpoints
# -------------------------
def test_broken_auth():
    print("\n[*] Testing Broken Authentication...")

    # Test with fake token
    fake_token = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyX2lkIjoxLCJyb2xlIjoiYWRtaW4ifQ.fake"
    headers = {"Authorization": f"Bearer {fake_token}"}
    r = requests.get(f"{BASE_URL}/api/user/1", headers=headers)
    if r.status_code == 200:
        log_finding(
            vuln="Broken Authentication - Invalid Token Accepted",
            severity="CRITICAL",
            detail="API accepted a forged/invalid JWT token",
            evidence=f"Fake token returned 200 OK"
        )
    else:
        print("  ✔ Fake token correctly rejected")

    # Test with no token
    r = requests.get(f"{BASE_URL}/api/user/1")
    if r.status_code == 200:
        log_finding(
            vuln="Broken Authentication - No Token Required",
            severity="CRITICAL",
            detail="Endpoint accessible without any token",
            evidence="GET /api/user/1 without token returned 200"
        )
    else:
        print("  ✔ No token correctly rejected")


# -------------------------
# Test 3 — No Auth on Delete
# Try deleting a user without any token
# -------------------------
def test_missing_auth_delete():
    print("\n[*] Testing Missing Authorization on Delete...")
    r = requests.delete(f"{BASE_URL}/api/user/3")
    if r.status_code == 200:
        log_finding(
            vuln="Broken Authentication - No Auth on Delete",
            severity="CRITICAL",
            detail="DELETE endpoint requires no authentication",
            evidence=f"DELETE /api/user/3 → {r.json()}"
        )
    else:
        print("  ✔ Delete correctly requires auth")


# -------------------------
# Test 4 — Mass Assignment
# Login as alice, try to escalate role to admin
# -------------------------
def test_mass_assignment():
    print("\n[*] Testing Mass Assignment...")
    token = get_token("alice", "alice123")
    if not token:
        return

    headers = {"Authorization": f"Bearer {token}"}

    # Try to update alice's role to admin
    r = requests.post(
        f"{BASE_URL}/api/user/2/update",
        headers=headers,
        json={"role": "admin"}
    )
    if r.status_code == 200:
        updated = r.json().get("user", {})
        if updated.get("role") == "admin":
            log_finding(
                vuln="Mass Assignment - Privilege Escalation",
                severity="HIGH",
                detail="User can update their own role to admin via API",
                evidence=f"POST /api/user/2/update with role=admin → role is now {updated.get('role')}"
            )
    else:
        print("  ✔ Mass assignment blocked")


# -------------------------
# Test 5 — Sensitive Data Exposure
# Check if API returns sensitive fields
# -------------------------
def test_sensitive_data():
    print("\n[*] Testing Sensitive Data Exposure...")
    token = get_token("alice", "alice123")
    if not token:
        return

    headers = {"Authorization": f"Bearer {token}"}
    r = requests.get(f"{BASE_URL}/api/user/2", headers=headers)

    if r.status_code == 200:
        data = r.json()
        sensitive_fields = ["ssn", "balance", "password"]
        found = [f for f in sensitive_fields if f in data]
        if found:
            log_finding(
                vuln="Sensitive Data Exposure",
                severity="HIGH",
                detail=f"API response contains sensitive fields: {found}",
                evidence=f"GET /api/user/2 → {data}"
            )


# -------------------------
# Test 6 — No Rate Limiting
# Send 20 rapid login requests
# -------------------------
def test_rate_limiting():
    print("\n[*] Testing Rate Limiting...")
    success_count = 0
    for i in range(20):
        r = requests.post(f"{BASE_URL}/api/login",
                          json={"username": "alice", "password": "alice123"})
        if r.status_code == 200:
            success_count += 1

    if success_count == 20:
        log_finding(
            vuln="No Rate Limiting - Brute Force Possible",
            severity="MEDIUM",
            detail="Login endpoint has no rate limiting — 20/20 requests succeeded",
            evidence=f"{success_count}/20 rapid requests all returned 200 OK"
        )
    else:
        print(f"  ✔ Rate limiting present — only {success_count}/20 succeeded")


# -------------------------
# Test 7 — JWT Weak Secret
# Try to forge admin token with known weak secret
# -------------------------
def test_jwt_weak_secret():
    print("\n[*] Testing JWT Weak Secret...")
    try:
        import jwt
        weak_secret = "supersecretkey123"
        forged_token = jwt.encode(
            {"user_id": 1, "role": "admin"},
            weak_secret,
            algorithm="HS256"
        )
        headers = {"Authorization": f"Bearer {forged_token}"}
        r = requests.get(f"{BASE_URL}/api/admin/panel", headers=headers)
        if r.status_code == 200:
            log_finding(
                vuln="JWT Weak Secret - Token Forgery",
                severity="CRITICAL",
                detail="JWT secret is weak and guessable — admin token forged successfully",
                evidence=f"Forged admin token accepted → {r.json().get('message')}"
            )
        else:
            print("  ✔ JWT secret appears strong")
    except Exception as e:
        print(f"  ✗ JWT test error: {e}")


# -------------------------
# Summary
# -------------------------
def print_summary():
    print("\n" + "="*50)
    print("  API SECURITY TEST SUMMARY")
    print("="*50)

    if not findings:
        print("  ✔ No vulnerabilities found")
        return

    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    counts = {s: 0 for s in severity_order}

    for f in findings:
        counts[f["severity"]] += 1

    for s in severity_order:
        if counts[s] > 0:
            print(f"  {s}: {counts[s]}")

    print(f"\n  Total findings: {len(findings)}")
    print("="*50)

    return findings


# -------------------------
# Main
# -------------------------
if __name__ == "__main__":
    print("="*50)
    print("  MobilePwn - API Security Tester")
    print(f"  Target: {BASE_URL}")
    print("="*50)

    test_idor()
    test_broken_auth()
    test_missing_auth_delete()
    test_mass_assignment()
    test_sensitive_data()
    test_rate_limiting()
    test_jwt_weak_secret()

    print_summary()