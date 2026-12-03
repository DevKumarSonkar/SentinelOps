# Engineering plan

## Delivered

1. Build authenticated API/UI, tenant-scoped repositories/findings, audit history, demo scans, risk score and machine-readable exports.
2. Add bounded Gitleaks/Trivy/Semgrep adapters for configured-root local source, Celery/Redis job progress and cancellation, schedules, trends and notifications.
3. Add account settings, redacted OpenAI-compatible analyst with fallback, repository policy, expiring fingerprint suppressions and Prometheus metrics.
4. Add PostgreSQL/Redis/Celery Compose services, migrations, security CI, Playwright desktop/mobile workflow and engineering documentation.
5. Record local and remote verification separately; do not mark current Docker/Trivy verified until the pushed workflow completes.

## Remaining in priority order

1. Install/pin the scanner binaries in the worker image, then verify real scanning, timeout, output limits and cancellation end-to-end with Docker Compose and authorized synthetic local fixtures.
2. Complete current GitHub Actions Docker build and Trivy image/filesystem scan.
3. Add GitHub OAuth or GitHub App installation authorization/import; keep arbitrary clone URLs rejected.
4. Add scanner binaries to a worker image, external notification providers and SBOM generation; validate Docker Compose worker behavior.
5. Perform additional query, load, accessibility and penetration testing before production use.
6. Commit and push the verified result, then record the remote CI outcome.
