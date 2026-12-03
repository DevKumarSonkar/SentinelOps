# Security policy

Report vulnerabilities privately to the repository owner. Do not submit exploit payloads against systems outside your authorization.

This application is an early portfolio project. Demo mode returns synthetic fixtures; real scanner adapters are implemented for configured local paths, but their binaries are not yet installed in the worker image. The CI Trivy job scans SentinelOps application images and repository configuration, not customer repositories. Do not treat the demo output or risk score as assurance. Protect `SECRET_KEY`, `INITIAL_ADMIN_TOKEN` and any AI key, enforce HTTPS behind a trusted proxy, use PostgreSQL with backups for shared deployment, restrict network exposure, and set non-default Compose secrets. API throttling is in-process and does not coordinate across replicas. GitHub OAuth and external notification providers are not implemented.

The previous CI image findings were fixed by updating OS packages/base images; the Trivy HIGH/CRITICAL gate remains enabled. The passing result for the prior revision is recorded in [TEST_RESULTS.md](TEST_RESULTS.md). A current Docker build and Trivy run after the latest backend/worker changes is pending. A point-in-time scan does not establish that future builds or deployments are vulnerability-free.

The local defensive review checked configured-root path resolution, out-of-root symlinks, shell-free scanner invocation, scanner time/output limits, queue capacity/cancellation, owner checks, AI context redaction, CSV formula injection and response security headers. Regression tests cover the implemented checks. The symlink test is skipped on hosts that cannot create symlinks. This review is not a penetration test; do not expose the service publicly as a production security gate.
