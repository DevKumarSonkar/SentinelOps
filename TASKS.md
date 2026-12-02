# Tasks

- [x] Initialize D: repository and document the implementation plan.
- [x] Implement account registration/login, refresh rotation/revocation, role-gated writes, one-time admin bootstrap/role management, ownership, throttling and audit events.
- [x] Implement the clearly labelled deterministic scanner adapter, normalized findings, deduplication, risk score, guidance fallback and JSON/CSV/SARIF exports.
- [x] Build the React dashboard and manually verify register ? repository ? scan ? findings ? remediation ? report in Chromium.
- [x] Add migrations, local SQLite setup, PostgreSQL/Redis Compose, non-root containers, health/readiness and CI jobs.
- [x] Add tests, linting, dependency checks, threat model, architecture, contribution and interview documentation.
- [x] Run backend/frontend tests, coverage, migrations, audits and browser checks; document actual output.
- [ ] Implement isolated real scanner adapters and asynchronous background jobs/cancellation.
- [ ] Implement GitHub OAuth and repository authorization, user account settings, external AI/redaction and notifications.
- [ ] Add production Prometheus metrics, scheduled scans, policies/suppressions, and repeatable Playwright tests.
- [ ] Execute Docker build/Trivy scan on a Docker-enabled runner; local Docker is unavailable.
- [x] Commit verified state and push to the requested private GitHub repository.
