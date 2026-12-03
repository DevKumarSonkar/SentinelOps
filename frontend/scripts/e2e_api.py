"""Start an isolated SQLite API for browser integration tests."""

from __future__ import annotations

import atexit
import os
import sys
import tempfile
from pathlib import Path

backend = Path(__file__).resolve().parents[2] / "backend"
sys.path.insert(0, str(backend))
database_file = Path(tempfile.gettempdir()) / f"sentinelops-e2e-{os.getpid()}.sqlite3"
os.environ["DATABASE_URL"] = f"sqlite:///{database_file.as_posix()}"
os.environ["SECRET_KEY"] = "playwright-only-test-key-not-for-production"
os.environ["CORS_ORIGINS"] = os.environ.get(
    "E2E_CORS_ORIGINS", "http://127.0.0.1:14173"
)

from app.main import Base, app, engine  # noqa: E402
import uvicorn  # noqa: E402

Base.metadata.create_all(engine)


def cleanup_database() -> None:
    engine.dispose()
    database_file.unlink(missing_ok=True)


atexit.register(cleanup_database)
uvicorn.run(
    app,
    host=os.environ.get("E2E_API_HOST", "127.0.0.1"),
    port=int(os.environ.get("E2E_API_PORT", "8000")),
    log_level="warning",
)
