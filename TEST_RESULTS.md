# Test results

Latest local verification after the current backend/frontend changes, before pushing this milestone:

- Backend lint/format: `ruff check app tests` and `ruff format --check app tests` passed.
- Backend tests: **29 passed, 1 skipped**, with **85% total measured coverage**. The skip is the symlink containment test because this Windows environment could not create the required symlink.
- Migrations: fresh in-memory SQLite Alembic upgrade passed through all **6 revisions**.
- Python dependency review: `pip-audit` reported no known vulnerabilities.
- Frontend unit tests: Vitest **1 passed**.
- Frontend production build: passed.
- Browser end-to-end: Playwright desktop and mobile workflows **2 passed**, including the analyst deterministic fallback path.
- JavaScript dependency review: `npm audit` reported **0 vulnerabilities**.
- Defensive review: checked local root canonicalization/symlink boundaries, fixed scanner argument vectors with no shell, bounded time/output/finding counts, account isolation, queue cancellation/capacity behavior, AI redaction and CSV formula injection. Regression tests cover these paths where practical. This was not a formal penetration test.
- Docker/Trivy: Docker is unavailable locally. GitHub Actions run [47053247994](https://github.com/DevKumarSonkar/SentinelOps/actions/runs/47053247994) passed API, scanner-worker and frontend image builds, Gitleaks 8.30.1 / Trivy 0.77.0 / Semgrep 1.187.0 worker CLI smoke checks, API/frontend HIGH/CRITICAL Trivy scans, and repository secret/IaC scanning.

## Remaining verification and limitations

- The worker image contains pinned Gitleaks, Trivy and Semgrep binaries. Compose run 47055046956 completed a queued real Gitleaks scan and persisted a normalized finding. The SBOM API/UI path and bounded parser have local coverage. Compose run 47057712228 verified actual Trivy CycloneDX output and download through the worker.
- Verify PostgreSQL/Redis/Celery scheduled scans, progress and cancellation end-to-end in Docker Compose.
- GitHub OAuth/import is not implemented. Slack/Discord webhook behavior is unit-tested with mocked HTTP calls, but no live credentials were configured.
- OpenAI-compatible analyst calls require configured credentials and have not been verified against a live provider; deterministic fallback is covered.
- No formal penetration test, production load test or deployment assessment has been performed.

- Compose smoke run 47054272295: the stack built and started; registration and queue dispatch reached a completed real scan, but the synthetic AWS example key was allowlisted and produced no finding. The fixture was changed to a synthetic GitHub token pattern so the CI assertion can verify finding persistence. This failure did not weaken scanner behavior or assertions.

- SBOM unit/API checks: bounded Trivy command and CycloneDX validation covered; persistence, download content type and cross-account denial pass.
- Local frontend after SBOM UI controls: Vitest 1 passed, production build passed, and Playwright desktop/mobile 2 passed.
- Earlier Compose and CI runs exposed fixture and scanner output issues; both were corrected. GitHub Actions run 47057712228 passed all jobs, including split synthetic-token secret scanning and the real Compose SBOM workflow.

- Webhook adapter: mocked Slack/Discord payload and URL allowlist tests pass; redirects, non-HTTPS URLs, untrusted hosts and delivery errors are safely rejected/handled.

- Latest remote verification: [GitHub Actions run 47057712228](https://github.com/DevKumarSonkar/SentinelOps/actions/runs/47057712228) succeeded across backend, frontend, E2E, Compose smoke and container-security jobs. Compose generated a Gitleaks finding and CycloneDX SBOM through PostgreSQL/Redis/Celery.
