"""Exercise the Compose API -> Redis -> Celery -> Gitleaks workflow in CI."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000"


def request(path: str, method: str = "GET", body: dict | None = None, token: str | None = None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=10) as response:
        return json.loads(response.read()) if response.status != 204 else None


def main() -> None:
    deadline = time.monotonic() + 180
    while True:
        try:
            request("/ready")
            break
        except (OSError, urllib.error.URLError):
            if time.monotonic() >= deadline:
                raise RuntimeError("Compose API did not become ready")
            time.sleep(2)

    email, password = "compose-smoke@example.test", "Synthetic-Compose-Password-48"
    request(
        "/api/auth/register",
        "POST",
        {"email": email, "password": password, "admin_token": "synthetic-admin-token"},
    )
    token = request("/api/auth/login", "POST", {"email": email, "password": password})[
        "access_token"
    ]
    repo = request(
        "/api/repositories",
        "POST",
        {"name": "Compose Gitleaks smoke", "local_path": "/authorized-repos/smoke"},
        token,
    )
    scan = request(f"/api/repositories/{repo['id']}/scans", "POST", {"mode": "real"}, token)

    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        state = request(f"/api/scans/{scan['id']}", token=token)
        if state["status"] == "completed":
            findings = request(f"/api/repositories/{repo['id']}/findings", token=token)
            if not any(row["scanner"] == "gitleaks" for row in findings):
                raise AssertionError(
                    f"Gitleaks completed without detecting the synthetic fixture: {state}"
                )
            break
        if state["status"] == "failed":
            raise AssertionError(f"Compose scan failed: {state.get('error')}")
        time.sleep(2)
    else:
        raise TimeoutError("Compose Gitleaks scan did not complete within 180 seconds")

    sbom = request(f"/api/repositories/{repo['id']}/scans", "POST", {"mode": "sbom"}, token)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        state = request(f"/api/scans/{sbom['id']}", token=token)
        if state["status"] == "completed":
            report = request(f"/api/scans/{sbom['id']}/sbom", token=token)
            if report.get("bomFormat") != "CycloneDX":
                raise AssertionError(f"Trivy returned an invalid CycloneDX SBOM: {report}")
            print("Compose queued Gitleaks scan and Trivy CycloneDX SBOM completed successfully.")
            return
        if state["status"] == "failed":
            raise AssertionError(f"Compose SBOM generation failed: {state.get('error')}")
        time.sleep(2)
    raise TimeoutError("Compose SBOM generation did not complete within 180 seconds")


if __name__ == "__main__":
    main()
