# Architecture

The React SPA talks to a FastAPI JSON API with bearer JWT authentication. SQLAlchemy persists users, refresh-token digests, repositories, scans, normalized findings, and audit events. SQLite is the default for local use; PostgreSQL is used by Compose. The scanner boundary is an adapter interface. The only shipped adapter is deterministic and demo-only; it neither clones nor executes repositories.

The risk score starts at 100 and subtracts 25 per critical, 12 per high, 5 per medium, and 1 per low unresolved finding, capped at 100 total deduction. It is a prioritization hint, not a guarantee. See docs/THREAT_MODEL.md.
