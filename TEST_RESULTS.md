# Test results

Last verified: 2026-12-03 on Windows, Python 3.14.4, Node 22.14, npm 10.9.

- Backend: `python -m pytest -q --cov=app --cov-report=term-missing` - **9 passed**; 91% total coverage (API module 90%, scanner module 100%). Covers registration/login, authorization and cross-account isolation, refresh revocation, throttling, administrator bootstrap/role changes, risk score/resolution, scan deduplication, GitHub URL validation, guidance and JSON/CSV/SARIF exports.
- Lint/format: `ruff check app tests` and `ruff format --check app tests` - passed.
- Python dependency review: `pip-audit -r requirements.txt` ? no known vulnerabilities reported.
- Migrations: Alembic upgrade on a fresh SQLite database completed; `alembic current` reported the initial schema revision as head. The README root-level command was also exercised.
- Frontend: `npm run build` ? passed. Initial bundle ~173 KB minified and chart chunk ~392 KB; no chunk warning after code splitting.
- Frontend unit: `npm test` ? 1 file, 1 test passed.
- JavaScript dependency review: `npm audit` ? zero vulnerabilities.
- Browser workflow: Chromium manual flow completed: register -> add repository -> demo scan -> inspect findings -> load remediation guidance -> download JSON and CSV reports. Browser testing found and fixed local CORS origin mismatch and CSV-as-JSON parsing. SARIF response format was verified through API tests.
- Responsive check: browser resized to narrow layout; document width did not exceed viewport. Browser enforced a 502 px minimum despite a 390 px request. Visual image files were not persisted because the browser filesystem tool denied paths outside its own workspace.
- Docker: not run locally; Docker is not installed in the current environment. CI contains image build and Trivy scanning jobs, which have not run yet.

A Starlette/httpx deprecation warning was emitted by TestClient; assertions passed. No coverage claim is made for unimplemented real scanner, background-worker, GitHub OAuth, or production-provider paths.
