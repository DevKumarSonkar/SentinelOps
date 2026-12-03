# SentinelOps interview guide

This guide describes the current project state. Scanner adapters and asynchronous workflows are implemented, but the worker image still needs scanner binaries and current Docker/Trivy verification. Keep that distinction clear in a portfolio presentation.

## Overview

SentinelOps is a self-hosted repository security platform built with React, FastAPI and SQLAlchemy. It supports authentication and roles, repository-scoped findings, demo scans and real scanner adapters for explicitly authorized local directories, transparent risk scoring, an async Celery job queue, schedules, persisted trends, suppression/policy controls, notifications, reports, and an AI analyst with deterministic fallback.

## Key architecture decisions

- **SQLite locally, PostgreSQL for Compose:** the default makes setup lightweight; PostgreSQL is the target for multi-user deployment. The current Compose integration still needs end-to-end validation.
- **Adapter boundary:** Gitleaks, Trivy and Semgrep reports normalize to one finding schema. Fixed commands use no shell, with time and output bounds. The worker image must install the scanner binaries before real tool execution works in Docker.
- **Local repository access:** scan roots are explicitly configured and canonicalized. This avoids arbitrary clone URLs and basic traversal, while GitHub OAuth/import remains future work.
- **Celery + Redis:** scan work runs outside the request, stores progress and supports cancellation; Celery beat dispatches scheduled scans. Explain that Docker integration is pending current verification.
- **Authorization:** access identity comes from the validated token; ownership checks are applied before resource access. Viewer/developer/admin roles separate read and write capability.
- **Risk score:** 100 minus capped severity weights (critical 25, high 12, medium 5, low 1). It is a prioritization cue, not probability or assurance.
- **AI analyst:** sends minimized/redacted context to an OpenAI-compatible provider when configured, with deterministic fallback. Repository text is treated as untrusted data; no automatic code changes occur.
- **Suppression and policy:** fingerprint-based suppressions require rationale and expire; repository severity policy and changes are auditable.

## Demo flow

1. Register and log in; account email/password changes require the current password.
2. Add a repository entry and explain that real scanning only uses a local path under configured authorized roots; OAuth import is not available.
3. Start a demo scan to show deterministic fixture output, or explain the queued real scanner path and its dependency on tools installed in the worker.
4. Inspect findings, persisted score trends, and compare scans by added/removed/unchanged findings; ask the analyst a question.
5. Show a policy, scheduled scan and expiring suppression; review in-app notifications and audit history.
6. Export JSON/CSV/SARIF and describe `/metrics`.
7. Explain which checks are CI versus product scans: Trivy CI scans the SentinelOps images/configuration, not a user repository.

## Evidence and current limits

Latest local results: backend 23 passed/1 skipped at 85% coverage, Ruff passed, five migrations passed on fresh SQLite, and pip-audit found no known vulnerabilities. Vitest 1 passed, frontend build passed, Playwright desktop/mobile 2 passed, and npm audit reported 0 vulnerabilities. Current Docker/Trivy is pending. External notification providers and GitHub OAuth are not implemented. See TEST_RESULTS.md for exact verification state.
