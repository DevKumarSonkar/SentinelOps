# Security policy

Report vulnerabilities privately to the repository owner. Do not submit exploit payloads against systems outside your authorization.

This application is an early portfolio project. Its demo scanner reports synthetic examples only. Do not use it as a security gate or treat its risk score as assurance. Protect `SECRET_KEY` and `INITIAL_ADMIN_TOKEN`, enforce HTTPS behind a trusted proxy, use PostgreSQL with backups for shared deployment, and restrict network exposure. Scanner process isolation and production hardening remain future work.
