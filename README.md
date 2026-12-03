# SentinelOps

SentinelOps is a self-hosted repository security workspace. It provides account-scoped repository inventory, deterministic demo scans, bounded Gitleaks/Trivy/Semgrep adapters for authorized local directories, normalized findings, transparent risk scoring, an AI analyst with deterministic fallback, Celery-backed scan jobs, scheduled scans, in-app and optional Slack/Discord webhook notifications, policies, expiring suppressions and machine-readable reports. Real scanning is available only when scanner binaries are installed in the worker runtime and the source is under an explicitly configured authorized root.

## Run locally

Requirements: Python 3.11+ and Node 22.12+. From the repository root:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements-dev.txt
alembic -c backend/alembic.ini upgrade head
uvicorn app.main:app --app-dir backend --reload
```

In another terminal:

```powershell
cd frontend
npm ci
npm run dev
```

Open http://localhost:5173. API docs are at http://127.0.0.1:8000/docs. The desktop and narrow-viewport workflow was manually inspected in Chromium; screenshots were not persisted as repository files. Set `VITE_API_URL` if the API is elsewhere. The default SQLite DB is `./sentinelops.db`.

## Docker

`docker compose up --build` starts PostgreSQL, Redis, API, Celery worker, scheduler and frontend. Copy `.env.example` to `.env`, replace all placeholder values with unique random values, and keep `.env` private. The Compose setup mounts `./authorized-repos` read-only at `/authorized-repos`; configure `AUTHORIZED_REPO_ROOTS` to that path to enable local source scans. The worker image installs pinned Gitleaks, Trivy and Semgrep versions; these tools are isolated from the smaller API image. The scanner binaries are checksum-verified during image build. Set `NOTIFICATION_WEBHOOK_URL` to an incoming webhook on `hooks.slack.com` or a Discord webhook URL to opt into scan notifications. Docker is optional for local UI/API development.

## Architecture

```mermaid
flowchart LR
  Browser[React + TypeScript] -->|Bearer access token| API[FastAPI]
  API --> DB[(SQLite default / PostgreSQL Compose)]
  API -->|enqueue| Redis[(Redis broker)]
  Redis --> Worker[Celery scanner worker]
  Scheduler[Celery beat] --> Redis
  Worker --> Scan[Demo or local scanner adapters]
  API --> Analyst[Redacted OpenAI-compatible analyst / fallback]
  API --> Export[JSON / CSV / SARIF]
  API --> Notifications[In-app notifications]
```

## Security model

Passwords use Argon2 hashing; access tokens are signed, short-lived JWTs. Refresh-token digests, roles, repositories, findings and audit events are persisted; rate limits use an in-process throttle. Local scans are limited to configured authorized roots, use fixed scanner commands without a shell, and apply time/output bounds. Repository scripts are not executed. The dedicated worker image includes pinned scanner binaries; GitHub OAuth/import is not implemented. See [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## API surface

For the first administrator, configure a private `INITIAL_ADMIN_TOKEN` before signup and enter it once in the registration form. Later accounts default to developer; administrators can assign roles in Settings. The bootstrap token stops creating administrators after one admin exists.


OpenAPI is served at `/docs`; routes cover authentication and account settings, repositories, scan job progress/cancellation, findings and suppressions, schedules, policies, trends, notifications, analyst guidance, audit events and JSON/CSV/SARIF reports and CycloneDX SBOM exports. `/metrics` exposes Prometheus metrics. Resource operations require an access token and are owner-scoped.

## Development and tests

```powershell
pip install -r backend\requirements-dev.txt
pytest -q --cov=app
cd frontend; npm install; npm run build; npm test
```

GitHub Actions runs Ruff, backend tests and coverage, Alembic migration, pip-audit, frontend unit tests/build, npm audit, Playwright E2E, Docker image builds, Trivy image scans, and a repository secrets/IaC scan. Latest GitHub Actions run [47057712228](https://github.com/DevKumarSonkar/SentinelOps/actions/runs/47057712228) passed backend, frontend, Playwright E2E, Compose smoke and container-security jobs; Compose exercised Gitleaks scanning and CycloneDX SBOM generation. Latest local verification: backend 29 passed/1 skipped with 85% coverage, Ruff passed, six fresh SQLite migrations passed, pip-audit found no known vulnerabilities, Vitest 1 passed, frontend build passed, Playwright desktop/mobile 2 passed, and npm audit found 0 vulnerabilities. Compose PostgreSQL/Redis/Celery Gitleaks and SBOM flows are verified; scheduled scan dispatch/cancellation still needs Compose coverage; see [TEST_RESULTS.md](TEST_RESULTS.md).

## Limitations

Real scanner adapters, queueing, scheduling, in-app and optional webhook notifications, persisted trends and scan comparisons, account settings, policy/suppression controls, AI redaction/fallback and metrics are implemented. Playwright desktop/mobile E2E is verified locally; Compose PostgreSQL/Redis/Celery Gitleaks and SBOM workflows passed in CI; scheduled dispatch/cancellation still needs dedicated Compose coverage. Real scans and CycloneDX SBOM generation use pinned, checksum-verified scanner executables in the dedicated worker image. Trivy?s official CycloneDX report format is documented [here](https://trivy.dev/docs/latest/guide/supply-chain/sbom/). Local source access is limited to explicitly configured roots. GitHub OAuth/import remains unimplemented; webhook notification delivery is opt-in and has not been tested against a live workspace. SQLite is suitable for local evaluation, not concurrent production workloads. A focused defensive code review was performed; no formal penetration test or production assessment has been done.

## Roadmap

1. Verify end-to-end Docker/Redis/PostgreSQL scanning and cancellation.
2. Verify Docker/Trivy and PostgreSQL/Redis/Celery end-to-end in CI/Compose.
3. Implement least-privilege GitHub OAuth/installation authorization and import; do not accept arbitrary clone URLs.
4. Add Compose coverage for scheduled scans/cancellation, then run formal security and load assessments.

See [TASKS.md](TASKS.md) for the active prioritized backlog and [TEST_RESULTS.md](TEST_RESULTS.md) for observed verification.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Never commit credentials or unredacted secrets. Run checks before proposing changes.
