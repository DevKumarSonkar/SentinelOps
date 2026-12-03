# Architecture

## Runtime components

The React + TypeScript SPA talks to a FastAPI JSON API. SQLAlchemy persists users, refresh-token digests, repository metadata, scans, normalized findings, suppression/policy configuration, schedules, notifications and audit events. SQLite is the low-friction local default; Compose provisions PostgreSQL and Redis.

```mermaid
flowchart LR
  UI[React SPA] --> API[FastAPI]
  API --> DB[(SQLite or PostgreSQL)]
  API -->|enqueue scan| Redis[(Redis broker)]
  Beat[Celery beat scheduler] --> Redis
  Redis --> Worker[Celery worker]
  Worker --> Adapters[Gitleaks / Trivy / Semgrep adapters]
  Worker -->|persist status and findings| DB
  API --> Analyst[Redacted OpenAI-compatible analyst or deterministic fallback]
  API --> Reports[JSON / CSV / SARIF]
  API --> Metrics[Prometheus /metrics]
```

## Scan lifecycle and repository boundary

The API validates ownership and scan mode, persists a queued scan and enqueues a job. The client polls a scan-status endpoint for status/progress and can request cancellation. Celery tasks update persisted job state and create in-app notifications. Periodic schedules enqueue scans using Celery beat.

For local-source mode, paths are resolved under configured `AUTHORIZED_REPO_ROOTS`; unconfigured or out-of-root paths are rejected. Adapters select fixed Gitleaks/Trivy/Semgrep commands, call subprocesses without a shell, apply a wall-clock timeout and cap scanner output. Parsers normalize JSON reports into SentinelOps findings and discard secret match contents. Repository-provided scripts are not run.

Adapter code and parser tests are present. The worker image currently does not install scanner binaries, so real tool execution requires those tools to be added to the runtime. GitHub OAuth/import is also not implemented; there is no arbitrary remote clone feature.

## Identity, risk and guidance

Passwords are Argon2 hashed; access JWTs are short lived and refresh tokens are stored only as digests. The API derives tenant ownership from the authenticated principal and scopes resource lookups accordingly. Roles are administrator, developer and viewer. Account email/password changes require the current password.

Risk begins at 100 and subtracts capped severity penalties for unresolved findings: 25 critical, 12 high, 5 medium, 1 low. Active suppressions use a fingerprint, justification and expiry and are auditable. A configured repository policy defines the severity threshold used to evaluate findings.

The analyst can use a configured OpenAI-compatible endpoint or deterministic fallback. External context is minimized/redacted; scanner output and repository contents are data, not instructions. No automatic repository edits are performed. External-provider behavior requires configured credentials and has not been verified in the current local run.

## Trends and scan comparisons

The API persists scan snapshots and exposes per-scan open finding counts and severity breakdowns. The dashboard chart uses those stored values rather than illustrative static points. Scan comparison uses finding fingerprints to classify entries as added, removed or unchanged between selected scan results.

## Verification limits

Latest local verification includes backend 23 passed/1 skipped at 85% total coverage, five fresh SQLite migrations, Ruff, pip-audit, Vitest 1, frontend build and Playwright desktop/mobile 2. The skip is a symlink test unavailable in the Windows environment. Current Docker/Trivy integration is pending. PostgreSQL/Redis/Celery deployment and actual scanner binary execution need an end-to-end Docker-enabled check.
