# Progress

- 2026-12-03: Initialized Git at `D:\Development\projects\SentinelOps`; local developer flow uses SQLite.
- 2026-12-03: Implemented authenticated/owner-scoped API, Argon2 passwords, access/refresh tokens, roles, audit trail, repositories, findings, demo scanner, score, guidance and JSON/CSV/SARIF reports.
- 2026-12-03: Added bounded Gitleaks/Trivy/Semgrep adapters for configured-root local source scans, scan job queue/progress/cancellation, periodic schedules, trends and in-app notifications, account email/password updates, redacted OpenAI-compatible analyst with fallback, repository policy/expiring fingerprint suppressions and Prometheus `/metrics`.
- 2026-12-03: Persisted scan trends now feed the dashboard chart; scan history compares added, removed and unchanged findings.
- 2026-12-03: Added PostgreSQL/Redis/Celery worker and scheduler Compose services, migrations, non-root images, CI dependency/code/security checks and Playwright desktop/mobile workflow.
- 2026-12-03: Latest local verification: Ruff check/format passed; backend 23 passed, 1 skipped with 85% coverage; fresh SQLite migration through five revisions passed; pip-audit found no known vulnerabilities; Vitest 1 passed; frontend build passed; Playwright 2 passed; npm audit found 0 vulnerabilities. See TEST_RESULTS.md.
- 2026-12-03: Completed a focused defensive review and added regression checks for local path/symlink boundaries, shell-free scanner invocation, bounded jobs, access control, AI redaction, CSV formula injection and security headers. This is not a formal penetration test.
- 2026-12-03: Remote run 47051784632 passed the original backend, frontend, Playwright E2E and container-security checks. Scanner worker CI revealed and fixed Debian package cleanup and non-root Semgrep HOME issues.
- Pending: Validate PostgreSQL/Redis/Celery operation end-to-end. GitHub OAuth/import and external notification providers remain unimplemented.

- 2026-12-03: Latest pushed CI run 47053247994 passed backend, frontend, Playwright E2E and container-security jobs. It built API, scanner-worker and frontend images; verified Gitleaks 8.30.1, Trivy 0.77.0 and Semgrep 1.187.0 as the non-root worker; and passed API/frontend image plus repository secrets/IaC scans.

- 2026-12-03: Added a Docker Compose CI workflow that starts Postgres, Redis, API, scanner worker and scheduler, then tests a real queued Gitleaks scan. The first run completed the scan but found the stock AWS sample allowlisted by Gitleaks; the fixture now uses a clearly synthetic GitHub token pattern and awaits CI verification.

- 2026-12-03: Added bounded Trivy CycloneDX SBOM generation in the scanner worker, per-scan persistence and owner-scoped download; the dashboard Reports page and repository actions can generate/download SBOMs. Backend tests pass 26/1 skipped at 85% coverage, six fresh SQLite migration revisions pass, frontend build/unit tests pass and desktop/mobile Playwright passes. The current Compose smoke test is being extended to verify real Trivy SBOM output.
- 2026-12-03: Compose workflow 47055046956 successfully started PostgreSQL, Redis, API, worker and scheduler and completed a queued Gitleaks scan with a normalized finding. Its separate repository Trivy secret scan caught the synthetic token literal in the CI script; the fixture is now split into string fragments and the pipeline rerun is pending.

- 2026-12-03: Added optional Slack/Discord webhook delivery for scan completion/failure. Destination validation accepts only the providers HTTPS webhook paths, disables redirects, limits payloads and treats delivery errors as non-fatal. Local mocked delivery/security tests pass; no live webhook credentials were used.
- 2026-12-03: The first Trivy SBOM Compose run failed because Trivy interpreted `--output -` as a file path in the read-only worker image. The adapter now omits `--output` to use Trivy stdout; the next run will verify actual output.

- 2026-12-03: GitHub Actions run 47057712228 passed all jobs: backend (including 29 tests plus one platform skip, Ruff and pip-audit), frontend (Vitest/build/audit), desktop/mobile Playwright, Compose PostgreSQL/Redis/Celery queued Gitleaks scan plus Trivy CycloneDX SBOM, and API/worker/frontend image and repository secret/IaC scans.
- Remaining: GitHub OAuth/installation authorization and import require an app configuration; formal penetration/load assessment remains an external review. Scheduled dispatch/cancellation needs dedicated Compose coverage.
