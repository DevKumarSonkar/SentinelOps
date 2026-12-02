# Threat model

## Assets and trust boundaries

Assets include user credentials, refresh token digests, repository metadata, findings, and audit records. The browser is untrusted. API inputs, repository names/URLs, and future scanner output are untrusted. Database and server environment are trusted deployment components.

## Main threats and mitigations

- Cross-account access: every repository, scan, and finding query is scoped through the authenticated owner; tests cover this boundary.
- Credential theft: Argon2 password hashes, signed short-lived access tokens, refresh token digest storage, and revocation on logout. Initial admin bootstrap token is an environment secret and can claim admin only while no admin exists.
- Abuse: registration/login throttles and bounded request schemas. Reverse-proxy rate limiting is still recommended.
- Command injection and malicious repository content: demo adapter does not invoke subprocesses or read/execute source. Real scanner workers require isolation before enabling.
- SSRF/path traversal: no URL fetching or local filesystem paths are accepted in the current API.
- Secret leakage: no external AI calls are made. Future providers must receive redacted minimal context.

## Residual risks

No production security assessment has been conducted. Configure HTTPS, secret management, backups, monitoring, strict ingress and dependency update review before any shared deployment. Synthetic scan results are not evidence of repository safety.
