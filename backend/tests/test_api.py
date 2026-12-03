import os
from datetime import UTC, datetime, timedelta

os.environ["DATABASE_URL"] = "sqlite://"

import pytest
from app.main import (
    Base,
    Finding,
    Scan,
    ScanSchedule,
    SessionLocal,
    User,
    _attempts,
    app,
    engine,
    settings,
)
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
    assert r.headers["content-security-policy"].startswith("default-src 'none'")
    assert r.headers["x-permitted-cross-domain-policies"] == "none"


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
    with SessionLocal() as db:
        db.get(Finding, findings.json()[0]["id"]).title = '=HYPERLINK("https://attacker.test")'
        db.commit()
    assert (
        client.get(f"/api/repositories/{rid}/reports/sarif", headers=h).json()["version"] == "2.1.0"
    )
    csv_report = client.get(f"/api/repositories/{rid}/reports/csv", headers=h).text
    assert csv_report.startswith("id,severity")
    assert "'=HYPERLINK" in csv_report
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


def test_settings_updates_and_password_rotation():
    register("settings@example.test")
    headers = login("settings@example.test")
    tokens = client.post(
        "/api/auth/login",
        json={"email": "settings@example.test", "password": TEST_PASSWORD},
    ).json()
    changed = client.patch(
        "/api/auth/me",
        headers=headers,
        json={
            "current_password": TEST_PASSWORD,
            "email": "new-settings@example.test",
            "new_password": "sentinelops-new-password",
        },
    )
    assert changed.status_code == 200
    assert changed.json()["email"] == "new-settings@example.test"
    assert (
        client.post(
            "/api/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "new-settings@example.test", "password": "sentinelops-new-password"},
        ).status_code
        == 200
    )


def test_suppression_policy_trends_and_metrics():
    register("policy@example.test")
    headers = login("policy@example.test")
    rid = client.post("/api/repositories", headers=headers, json={"name": "policy"}).json()["id"]
    client.post(f"/api/repositories/{rid}/scans", headers=headers)
    findings = client.get(f"/api/repositories/{rid}/findings", headers=headers).json()
    critical = next(item for item in findings if item["severity"] == "critical")
    suppressed = client.post(
        f"/api/findings/{critical['id']}/suppressions",
        headers=headers,
        json={"justification": "Accepted risk while migrating legacy credentials", "days": 14},
    )
    assert suppressed.status_code == 201
    assert len(client.get(f"/api/repositories/{rid}/suppressions", headers=headers).json()) == 1
    assert client.get(f"/api/repositories/{rid}/summary", headers=headers).json()["score"] == 83
    assert (
        client.get(f"/api/repositories/{rid}/summary", headers=headers).json()["policy"]["passed"]
        is True
    )
    client.post(f"/api/repositories/{rid}/scans", headers=headers)
    assert client.get(f"/api/repositories/{rid}/summary", headers=headers).json()["score"] == 83
    policy = client.put(
        f"/api/repositories/{rid}/policy", headers=headers, json={"block_on": "high"}
    )
    assert policy.json()["block_on"] == "high"
    assert (
        client.get(f"/api/repositories/{rid}/summary", headers=headers).json()["policy"]["passed"]
        is False
    )
    assert len(client.get(f"/api/repositories/{rid}/trends", headers=headers).json()) == 2
    assert "sentinelops_scans_total" in client.get("/metrics").text
    scans = client.get(f"/api/repositories/{rid}/scans", headers=headers).json()
    compared = client.get(
        f"/api/repositories/{rid}/scans/compare?from_scan={scans[1]['id']}&to_scan={scans[0]['id']}",
        headers=headers,
    ).json()
    assert compared["unchanged"] == 3 and compared["added"] == [] and compared["removed"] == []


def test_authorized_local_paths_and_queued_scan(monkeypatch, tmp_path):
    register("local-scan@example.test")
    headers = login("local-scan@example.test")
    allowed = tmp_path / "repos"
    source = allowed / "sample"
    source.mkdir(parents=True)
    monkeypatch.setattr(settings, "authorized_repo_roots", str(allowed))
    monkeypatch.setattr(settings, "scan_queue_enabled", True)
    outside = client.post(
        "/api/repositories",
        headers=headers,
        json={"name": "outside", "local_path": str(tmp_path)},
    )
    assert outside.status_code == 403
    repo = client.post(
        "/api/repositories",
        headers=headers,
        json={"name": "local", "local_path": str(source)},
    )
    assert repo.status_code == 201
    from app.tasks import execute_scan

    class Enqueued:
        id = "fake-task-id"

    monkeypatch.setattr(execute_scan, "apply_async", lambda args: Enqueued())
    queued = client.post(
        f"/api/repositories/{repo.json()['id']}/scans", headers=headers, json={"mode": "real"}
    )
    assert queued.status_code == 201 and queued.json()["status"] == "queued"
    duplicate = client.post(
        f"/api/repositories/{repo.json()['id']}/scans",
        headers=headers,
        json={"mode": "real"},
    )
    assert duplicate.status_code == 409
    status = client.get(f"/api/scans/{queued.json()['id']}", headers=headers)
    assert status.json()["progress"] == 0
    monkeypatch.setattr("app.tasks.celery_app.control.revoke", lambda *args, **kwargs: None)
    cancelled = client.post(f"/api/scans/{queued.json()['id']}/cancel", headers=headers)
    assert cancelled.json()["status"] == "cancelled"


def test_queue_unavailable_does_not_leave_scan_queued(monkeypatch):
    register("queue-error@example.test")
    headers = login("queue-error@example.test")
    repo_id = client.post(
        "/api/repositories", headers=headers, json={"name": "queue-error"}
    ).json()["id"]
    monkeypatch.setattr(settings, "scan_queue_enabled", True)
    from app.tasks import execute_scan
    from kombu.exceptions import OperationalError

    def unavailable(*args, **kwargs):
        raise OperationalError("synthetic broker outage")

    monkeypatch.setattr(execute_scan, "apply_async", unavailable)
    response = client.post(
        f"/api/repositories/{repo_id}/scans", headers=headers, json={"mode": "demo"}
    )
    assert response.status_code == 503
    status = client.get(f"/api/repositories/{repo_id}/scans", headers=headers).json()[0]
    assert status["status"] == "failed" and "unavailable" in status["error"]


def test_background_demo_task_persists_findings():
    register("worker@example.test")
    headers = login("worker@example.test")
    repo = client.post("/api/repositories", headers=headers, json={"name": "worker"}).json()
    from app.tasks import execute_scan

    with SessionLocal() as db:
        scan = Scan(repository_id=repo["id"], mode="demo", status="queued")
        db.add(scan)
        db.commit()
        scan_id = scan.id
    assert execute_scan.run(scan_id)["status"] == "completed"
    result = client.get(f"/api/scans/{scan_id}", headers=headers).json()
    assert result["progress"] == 100 and result["finding_count"] == 3
    assert (
        client.get("/api/notifications", headers=headers).json()[0]["title"]
        == "Repository scan completed"
    )


def test_schedule_requires_worker_and_is_owner_scoped(monkeypatch):
    register("schedule-owner@example.test")
    owner = login("schedule-owner@example.test")
    repo = client.post("/api/repositories", headers=owner, json={"name": "scheduled"}).json()
    assert (
        client.put(
            f"/api/repositories/{repo['id']}/schedule",
            headers=owner,
            json={"mode": "demo", "interval_hours": 12, "enabled": True},
        ).status_code
        == 503
    )
    monkeypatch.setattr(settings, "scan_queue_enabled", True)
    scheduled = client.put(
        f"/api/repositories/{repo['id']}/schedule",
        headers=owner,
        json={"mode": "demo", "interval_hours": 12, "enabled": True},
    )
    assert scheduled.status_code == 200 and scheduled.json()["interval_hours"] == 12
    with SessionLocal() as db:
        row = db.query(ScanSchedule).filter_by(repository_id=repo["id"]).one()
        row.next_run_at = datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=1)
        db.commit()
    from app.tasks import dispatch_scheduled_scans, execute_scan

    queued: list[int] = []
    monkeypatch.setattr(execute_scan, "delay", lambda scan_id: queued.append(scan_id))
    assert dispatch_scheduled_scans.run() == 1
    assert len(queued) == 1
    register("schedule-viewer@example.test")
    viewer = login("schedule-viewer@example.test")
    assert client.get(f"/api/repositories/{repo['id']}/schedule", headers=viewer).status_code == 404


def test_real_scan_worker_normalizes_and_persists_results(monkeypatch, tmp_path):
    register("real-worker@example.test")
    headers = login("real-worker@example.test")
    root = tmp_path / "authorized"
    source = root / "repo"
    source.mkdir(parents=True)
    monkeypatch.setattr(settings, "authorized_repo_roots", str(root))
    repo = client.post(
        "/api/repositories",
        headers=headers,
        json={"name": "real-local", "local_path": str(source)},
    ).json()
    with SessionLocal() as db:
        scan = Scan(repository_id=repo["id"], mode="real", status="queued")
        db.add(scan)
        db.commit()
        scan_id = scan.id

    finding = {
        "title": "sample-package: CVE-2025-1234",
        "severity": "high",
        "category": "dependency",
        "scanner": "trivy",
        "identifier": "CVE-2025-1234",
        "file_path": "requirements.txt",
        "line_number": None,
        "description": "Synthetic parser result for worker wiring test.",
        "remediation": "Upgrade the package.",
    }
    monkeypatch.setattr(settings, "scanner_list", "trivy")
    monkeypatch.setattr(
        "app.scanner_adapters.scan_directory", lambda scanner, path, **kwargs: [finding]
    )
    from app.tasks import execute_scan

    assert execute_scan.run(scan_id)["finding_count"] == 1
    result = client.get(f"/api/repositories/{repo['id']}/findings", headers=headers).json()
    assert result[0]["scanner"] == "trivy" and result[0]["identifier"] == "CVE-2025-1234"


def test_sbom_worker_persists_cyclonedx_and_owner_scoped_download(monkeypatch, tmp_path):
    register("sbom-owner@example.test")
    headers = login("sbom-owner@example.test")
    root = tmp_path / "authorized"
    source = root / "repo"
    source.mkdir(parents=True)
    monkeypatch.setattr(settings, "authorized_repo_roots", str(root))
    monkeypatch.setattr(settings, "scan_queue_enabled", True)
    repo = client.post(
        "/api/repositories",
        headers=headers,
        json={"name": "sbom-local", "local_path": str(source)},
    ).json()
    from app.tasks import execute_scan

    class Enqueued:
        id = "sbom-task-id"

    monkeypatch.setattr(execute_scan, "apply_async", lambda args: Enqueued())
    queued = client.post(
        f"/api/repositories/{repo['id']}/scans", headers=headers, json={"mode": "sbom"}
    )
    assert queued.status_code == 201 and queued.json()["status"] == "queued"
    report = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
    monkeypatch.setattr("app.scanner_adapters.generate_sbom", lambda path: report)
    assert execute_scan.run(queued.json()["id"])["status"] == "completed"
    status = client.get(f"/api/scans/{queued.json()['id']}", headers=headers).json()
    assert status["sbom_ready"] is True
    downloaded = client.get(f"/api/scans/{queued.json()['id']}/sbom", headers=headers)
    assert downloaded.status_code == 200
    assert downloaded.headers["content-type"].startswith("application/vnd.cyclonedx+json")
    assert downloaded.json() == report
    register("sbom-other@example.test")
    other = login("sbom-other@example.test")
    assert client.get(f"/api/scans/{queued.json()['id']}/sbom", headers=other).status_code == 404


def test_analyst_redacts_provider_context_and_uses_fallback(monkeypatch):
    register("analyst@example.test")
    headers = login("analyst@example.test")
    repo_id = client.post("/api/repositories", headers=headers, json={"name": "analyst"}).json()[
        "id"
    ]
    client.post(f"/api/repositories/{repo_id}/scans", headers=headers)
    with SessionLocal() as db:
        finding = db.query(Finding).join(Scan).filter(Scan.repository_id == repo_id).first()
        finding.title = "token=never-send-this dev@example.test"
        db.commit()
    assert (
        client.post(
            "/api/analyst/ask",
            headers=headers,
            json={"repository_id": repo_id, "question": "What should I fix?"},
        ).json()["mode"]
        == "deterministic-fallback"
    )
    monkeypatch.setattr(settings, "ai_api_key", "fixture-only-key")
    monkeypatch.setattr(settings, "ai_base_url", "https://ai.example.test/v1")

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "choices": [
                    {
                        "message": {
                            "content": "Rotate token=example-secret and contact dev@example.test"
                        }
                    }
                ]
            }

    def fake_post(url, **kwargs):
        prompt = kwargs["json"]["messages"][1]["content"]
        assert "never-send-this" not in prompt
        assert "[REDACTED_EMAIL]" in prompt
        assert kwargs["headers"]["Authorization"] == "Bearer fixture-only-key"
        return Response()

    monkeypatch.setattr("app.main.httpx.post", fake_post)
    answer = client.post(
        "/api/analyst/ask",
        headers=headers,
        json={"repository_id": repo_id, "question": "How do I remediate this?"},
    ).json()
    assert answer["mode"] == "openai-compatible"
    assert "[REDACTED]" in answer["answer"] and "dev@example.test" not in answer["answer"]
