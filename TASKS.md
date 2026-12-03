# Tasks

## Verified foundation

- [x] Initialize the repository on D: and document the architecture and plan.
- [x] Implement registration/login, refresh rotation/revocation, role-gated writes, one-time administrator bootstrap/role changes, ownership checks, in-process throttling and user-scoped audit events.
- [x] Implement explicitly labelled deterministic demo scans, normalized findings, deduplication, transparent risk scoring, fallback remediation guidance and JSON/CSV/SARIF exports.
- [x] Build the React dashboard and manually exercise registration → repository → demo scan → findings → guidance → report in Chromium.
- [x] Add Alembic schema, SQLite local mode, PostgreSQL/Redis Compose services, health/readiness endpoints, non-root application images and CI.
- [x] Run backend/frontend checks and record measured outcomes in TEST_RESULTS.md.
- [x] Fix CI image vulnerabilities while preserving the Trivy HIGH/CRITICAL gate; remote CI run 47043287916 passed backend, frontend, image and filesystem scans.
- [x] Push verified commits to the configured private GitHub repository.

## Active backlog (priority order)

- [x] Implement bounded Gitleaks, Trivy and Semgrep adapters with normalized JSON parsing and secret redaction. Missing binaries and malformed reports return explicit errors; repository scripts are never executed.
- [x] Restrict local source paths to explicitly configured authorized roots; reject traversal and out-of-root paths.
- [x] Implement Redis/Celery scan queue, job progress/status, bounded scanner execution and cancellation; retain demo mode.
- [x] Add periodic scheduled scans, persisted trends, in-app notifications, repository policy and expiring fingerprint-based finding suppressions.
- [x] Feed persisted scan trends into the dashboard chart and compare scan histories by added/removed/unchanged findings.
- [x] Add account email/password updates and OpenAI-compatible analyst integration with deterministic fallback and context redaction.
- [x] Add Prometheus-compatible `/metrics` endpoint.
- [x] Add Playwright workflow tests for desktop and mobile and include an E2E CI job; latest local run passed 2 browser tests.
- [x] Measure current backend coverage after business-logic changes; 85% total coverage across 23 passing tests (one platform-dependent symlink test skipped).
- [x] Add pinned Gitleaks, Trivy and Semgrep versions with release checksum verification to a dedicated worker image; keep the API image separate. CI 47053247994 built the image and verified all three non-root CLI commands.
- [ ] Implement GitHub OAuth/installation authorization and import. Current repository scanning uses only local paths under configured authorized roots.
- [x] Generate and download CycloneDX SBOMs through bounded Trivy work in the authorized scanner worker; Compose smoke coverage is pending CI.
- [x] Add opt-in Slack/Discord webhook notifications with HTTPS host/path allowlists, no redirects, bounded payloads and failure isolation.
- [x] Review local path boundaries, symlink escapes, fixed-argv subprocess execution, scan time/output/queue bounds, cross-account access, cancellation, prompt-data redaction, CSV formula injection, and security headers; add focused regression coverage.
- [x] Verify PostgreSQL/Redis/Celery queued real Gitleaks scanning in Compose CI (run 47055046956).
- [ ] Run a formal penetration test and production load assessment.
- [ ] Review OpenAPI, dependency pinning/update strategy, Docker Compose ergonomics and docs after the features above land.
- [x] Push this milestone and verify its GitHub Actions run 47053247994, including scanner-worker image build and CLI smoke checks.

## Known environment constraints

- [x] Run current Docker image builds and Trivy checks in CI (run 47053247994); Docker is not installed locally.
- [x] Verify a queued real Gitleaks scan through PostgreSQL/Redis/Celery in Compose CI.
- [ ] Verify Trivy SBOM generation in Compose CI and scheduled scan/cancellation behavior.
- [x] Re-run Playwright after the latest UI changes; 2 desktop/mobile tests passed locally.
- [ ] GitHub OAuth/import and production webhook credentials are not configured; notification tests use mocked providers only.
