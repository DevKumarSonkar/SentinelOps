# Interview guide

- **Why FastAPI?** Typed request/response validation and generated OpenAPI make the service easy to explore while keeping boundaries explicit.
- **Why SQLite first?** A local demo starts without privileged services or substantial memory. Compose supplies PostgreSQL for realistic deployment practice.
- **How is tenant isolation enforced?** Every data lookup derives ownership from the authenticated principal, not a caller-provided user ID.
- **Why adapter-based scanning?** Scanner-specific parsers can map to one normalized finding schema without letting scanner details leak through APIs.
- **What does the demo scanner do?** It emits deterministic synthetic findings. It does not scan source; this makes demos reproducible without implying coverage.
- **How is risk scored?** A documented capped severity penalty yields an understandable 0–100 prioritization measure.
- **What remains before production?** Isolated scanner workers, verified real adapters, operational controls, threat-model review and security assessment.
