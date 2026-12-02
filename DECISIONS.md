# Decisions

- Default persistence is SQLite to preserve a low-resource, no-service local path; Docker Compose uses PostgreSQL.
- Redis is provisioned in Compose for a future worker integration, but no Celery worker or asynchronous scan state is claimed.
- The shipped scanner boundary is `ScannerAdapter`; only `DemoScanner` is enabled, with synthetic results. Real scanners are not silently faked.
- Repo URLs are HTTPS GitHub metadata only; URLs with credentials or non-GitHub hosts are rejected, and no URL is fetched.
- Local repository paths are not accepted until a safe-root authorization model and isolated scanner worker exist.
- Password hashes use Argon2; access tokens are short-lived JWTs; opaque refresh tokens are stored as digests and revoked on rotation/logout.
- Writes require developer/admin roles; viewer accounts are read-only. Public signup creates developers. The configured bootstrap token provisions at most one initial admin; admin-only endpoints manage developer/viewer/admin roles.
- Risk score starts at 100 and subtracts capped unresolved severity weights (critical 25, high 12, medium 5, low 1); deduplicate repeated findings by category/path/identifier.
- Recharts loads as a separate chunk to keep the initial SPA bundle smaller.
