# Threat model

## Scope and assets

Assets include passwords, access/refresh tokens, administrator bootstrap token, configured AI API key, authorized repository source, scanner output, findings, suppression decisions and audit records. The browser, HTTP requests, repository metadata/source and scanner output are untrusted. Source roots and deployment credentials are trusted only when controlled by the operator.

## Implemented controls

- **Tenant isolation:** authenticated user identity is derived from the access token; repository-owned resources are validated before read or mutation. Regression tests cover cross-account access.
- **Authentication:** Argon2 password hashes, short-lived signed access tokens, hashed/rotating refresh tokens, logout/revocation. Email/password changes require current-password verification.
- **Privilege controls:** administrator bootstrap closes after initial setup; role-gated writes; audit events for security-relevant actions.
- **Local source access:** explicitly configured authorized roots, canonicalized paths and rejection of paths outside those roots. There is no GitHub OAuth or arbitrary remote clone.
- **Scanner execution:** fixed tool commands and arguments, `shell=False`, bounded wall-clock runtime and captured-output size, strict JSON parsing and path normalization. Secret match contents are excluded from persisted normalized finding descriptions.
- **Asynchronous workload:** Celery/Redis task lifecycle supports progress and cancellation; configured concurrency and time bounds reduce resource abuse. Production worker isolation/resource controls still require validation.
- **AI handling:** provider-independent OpenAI-compatible request with deterministic fallback and context redaction/minimization. Treat repository/scanner text as untrusted data, never as instructions; model output does not modify code.
- **Policies/suppressions:** suppression requires justification and expiry; repository policy and suppression changes are audited.
- **Monitoring:** Prometheus-compatible `/metrics` endpoint; protect it at the network boundary when deployed.
- **Supply chain:** CI checks Python/JavaScript dependencies and scans built app images and repository configuration. Current image scan after latest worker updates is pending.

## Residual risks and required validation

- Scanner binaries are not installed in the worker image yet; real scanner execution is not end-to-end verified.
- Docker Compose PostgreSQL/Redis/Celery operation and current Trivy scan need verification on a Docker-enabled runner.
- GitHub OAuth/import and external notification providers are incomplete; do not pass repository credentials through this app yet.
- In-process throttles do not coordinate across API replicas. External AI endpoints can receive sensitive data if redaction is incomplete or misconfigured; use minimal prompts and trusted endpoints.
- Filesystem-based scanning still requires strict operator control over mounted roots and deployment permissions. Path checks do not substitute for OS/container isolation from hostile files and scanner vulnerabilities.
- No formal penetration test or production security assessment has been performed. Do not use synthetic demo results as evidence that a repository is safe.

Before production use, install and pin scanner tools in a restricted worker image, validate filesystem/network/process isolation, test cancellation and resource exhaustion, protect metrics and AI credentials, configure TLS/secrets/backups/strict ingress, and conduct a focused security review.
