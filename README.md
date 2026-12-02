# SentinelOps

SentinelOps is a self-hosted repository security workspace. The initial build provides account-scoped repository inventory, deterministic demonstration scans, normalized findings, transparent risk scoring, an AI-guidance fallback and machine-readable reports. Demo results are always labelled; no claim of real source analysis is made.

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

`docker compose up --build` runs a PostgreSQL-backed API and frontend. Redis is provisioned for the planned job-worker integration; no Celery worker is enabled in this demo build. Copy `.env.example` to `.env`, replace all placeholder values with unique random values, and keep `.env` private. Docker is optional for local development.

## Architecture

```mermaid
flowchart LR
  Browser[React + TypeScript] -->|Bearer access token| API[FastAPI]
  API --> DB[(SQLite default / PostgreSQL Compose)]
  API --> Scan[Scanner adapter interface]
  Scan --> Demo[Deterministic demo adapter]
  API --> Analyst[Rule-based analyst fallback]
  API --> Export[JSON / CSV / SARIF]
```

## Security model

Passwords use Argon2 hashing; access tokens are signed, short-lived JWTs. Refresh-token digests, roles, repositories, findings and audit events are persisted; rate limits use an in-process throttle. Local repository paths are not accepted or read by this demo implementation. The demo adapter never executes repository content or subprocesses. See [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## API surface

For the first administrator, configure a private `INITIAL_ADMIN_TOKEN` before signup and enter it once in the registration form. Later accounts default to developer; administrators can assign roles in Settings. The bootstrap token stops creating administrators after one admin exists.


OpenAPI is served at `/docs`; the core routes cover auth, account identity, repositories, demo scans, findings, guidance, audit events and JSON/CSV/SARIF exports. Reports and all repository operations require an access token and are owner-scoped.

## Development and tests

```powershell
pip install -r backend\requirements-dev.txt
pytest -q --cov=app
cd frontend; npm install; npm run build; npm test
```

The GitHub Actions workflow runs backend and frontend checks. The register ? add repository ? demo scan ? findings ? remediation guidance ? CSV report workflow was manually exercised in Chromium. A repeatable Playwright test is not yet configured.

## Limitations

The current scan adapter produces synthetic examples and does not invoke Gitleaks, Trivy, Semgrep or dependency databases. GitHub OAuth authorization/import, real Gitleaks/Trivy/Semgrep/dependency adapters, background scan jobs/cancellation, external AI providers, policy enforcement and production deployment need further implementation and review. SQLite is suitable for local evaluation, not concurrent production workloads.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Never commit credentials or unredacted secrets. Run checks before proposing changes.
