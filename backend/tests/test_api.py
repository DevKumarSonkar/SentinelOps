import os

os.environ["DATABASE_URL"] = "sqlite://"

import pytest
from app.main import Base, SessionLocal, User, _attempts, app, engine, settings
from fastapi.testclient import TestClient

Base.metadata.create_all(engine)

client = TestClient(app)
TEST_PASSWORD = "sentinelops-" + "fixture"
BOOTSTRAP_TOKEN = "fixture-" + "bootstrap"


@pytest.fixture(autouse=True)
def reset_throttles():
    _attempts.clear()
    yield
    _attempts.clear()


def register(email):
    return client.post(
        "/api/auth/register",
        json={"email": email, "password": TEST_PASSWORD},
    ).json()


def login(email):
    r = client.post("/api/auth/login", json={"email": email, "password": TEST_PASSWORD})
    assert r.status_code == 200
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def test_health_and_security_headers():
    r = client.get("/health")
    assert r.json() == {"status": "ok"}
    assert r.headers["x-frame-options"] == "DENY"


def test_owner_flow_and_exports():
    register("alice@example.test")
    h = login("alice@example.test")
    repo = client.post("/api/repositories", headers=h, json={"name": "sample"})
    assert repo.status_code == 201
    rid = repo.json()["id"]
    scan = client.post(f"/api/repositories/{rid}/scans", headers=h)
    assert scan.status_code == 201 and scan.json()["mode"] == "demo"
    findings = client.get(f"/api/repositories/{rid}/findings", headers=h)
    assert len(findings.json()) == 3
    assert client.get(f"/api/repositories/{rid}/summary", headers=h).json()["score"] == 58
    assert (
        client.get(f"/api/repositories/{rid}/reports/sarif", headers=h).json()["version"] == "2.1.0"
    )
    assert client.get(f"/api/repositories/{rid}/reports/csv", headers=h).text.startswith(
        "id,severity"
    )
    assert (
        client.get(f"/api/findings/{findings.json()[0]['id']}/guidance", headers=h).json()["mode"]
        == "deterministic-fallback"
    )


def test_cross_account_isolation_and_logout():
    register("bob@example.test")
    bob = login("bob@example.test")
    repo = client.post("/api/repositories", headers=bob, json={"name": "private"}).json()
    register("carol@example.test")
    carol = login("carol@example.test")
    assert client.get(f"/api/repositories/{repo['id']}/summary", headers=carol).status_code == 404
    token = client.post(
        "/api/auth/login",
        json={"email": "bob@example.test", "password": TEST_PASSWORD},
    ).json()
    assert (
        client.post(
            "/api/auth/logout",
            headers=bob,
            json={"refresh_token": token["refresh_token"]},
        ).status_code
        == 204
    )
    assert (
        client.post("/api/auth/refresh", json={"refresh_token": token["refresh_token"]}).status_code
        == 401
    )


def test_risk_formula_and_resolution():
    register("dana@example.test")
    h = login("dana@example.test")
    rid = client.post("/api/repositories", headers=h, json={"name": "risk"}).json()["id"]
    client.post(f"/api/repositories/{rid}/scans", headers=h)
    f = client.get(f"/api/repositories/{rid}/findings", headers=h).json()
    critical = next(item for item in f if item["severity"] == "critical")
    assert client.patch(
        f"/api/findings/{critical['id']}", headers=h, json={"resolved": True}
    ).json()["resolved"]
    assert client.get(f"/api/repositories/{rid}/summary", headers=h).json()["score"] == 83


def test_auth_required_and_password_policy():
    assert client.get("/api/repositories").status_code == 401
    assert (
        client.post(
            "/api/auth/register",
            json={"email": "short@example.test", "password": "tiny"},
        ).status_code
        == 422
    )


def test_scan_dedup_and_read_only_role():
    register("viewer@example.test")
    h = login("viewer@example.test")
    with SessionLocal() as db:
        account = db.query(User).filter_by(email="viewer@example.test").one()
        account.role = "viewer"
        db.commit()
    repo = client.post("/api/repositories", headers=h, json={"name": "read-only"})
    assert repo.status_code == 403
    # Restore write role through controlled test setup and verify repeated scans deduplicate findings.
    with SessionLocal() as db:
        account = db.query(User).filter_by(email="viewer@example.test").one()
        account.role = "developer"
        db.commit()
    repo = client.post("/api/repositories", headers=h, json={"name": "dedup"}).json()
    rid = repo["id"]
    client.post(f"/api/repositories/{rid}/scans", headers=h)
    client.post(f"/api/repositories/{rid}/scans", headers=h)
    assert len(client.get(f"/api/repositories/{rid}/findings", headers=h).json()) == 3
    assert client.get(f"/api/repositories/{rid}/summary", headers=h).json()["score"] == 58


def test_repository_url_rejects_credentials_and_non_github():
    register("urls@example.test")
    h = login("urls@example.test")
    bad = [
        "https://user:token@github.com/org/repo",
        "https://127.0.0.1/private",
        "http://github.com/org/repo",
    ]
    for url in bad:
        assert (
            client.post(
                "/api/repositories", headers=h, json={"name": "unsafe-url", "url": url}
            ).status_code
            == 422
        )
    good = client.post(
        "/api/repositories",
        headers=h,
        json={"name": "allowed", "url": "https://github.com/org/repo"},
    )
    assert good.status_code == 201


def test_auth_rate_limits():
    for i in range(5):
        response = client.post(
            "/api/auth/register",
            json={"email": f"limit-{i}@example.test", "password": TEST_PASSWORD},
        )
        assert response.status_code == 201
    blocked_register = client.post(
        "/api/auth/register",
        json={"email": "limit-extra@example.test", "password": TEST_PASSWORD},
    )
    assert blocked_register.status_code == 429

    for _ in range(8):
        client.post("/api/auth/login", json={"email": "nobody@example.test", "password": "wrong"})
    blocked_login = client.post(
        "/api/auth/login", json={"email": "nobody@example.test", "password": "wrong"}
    )
    assert blocked_login.status_code == 429


def test_admin_bootstrap_and_role_management():
    settings.initial_admin_token = BOOTSTRAP_TOKEN
    created = client.post(
        "/api/auth/register",
        json={
            "email": "first-admin@example.test",
            "password": TEST_PASSWORD,
            "admin_token": BOOTSTRAP_TOKEN,
        },
    )
    assert created.status_code == 201
    assert created.json()["role"] == "admin"
    admin = login("first-admin@example.test")
    viewer = client.post(
        "/api/auth/register",
        json={"email": "assigned-viewer@example.test", "password": TEST_PASSWORD},
    )
    assert viewer.status_code == 201 and viewer.json()["role"] == "developer"
    assert (
        client.patch(
            f"/api/admin/users/{viewer.json()['id']}/role",
            headers=admin,
            json={"role": "viewer"},
        ).json()["role"]
        == "viewer"
    )
    viewer_auth = login("assigned-viewer@example.test")
    assert (
        client.post(
            "/api/repositories", headers=viewer_auth, json={"name": "read-only"}
        ).status_code
        == 403
    )
    assert client.get("/api/admin/users", headers=viewer_auth).status_code == 403
    second_admin = client.post(
        "/api/auth/register",
        json={
            "email": "second-admin@example.test",
            "password": TEST_PASSWORD,
            "admin_token": BOOTSTRAP_TOKEN,
        },
    )
    assert second_admin.status_code == 409
