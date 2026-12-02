from collections.abc import Generator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
from secrets import token_urlsafe
from typing import Literal

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer
from pwdlib import PasswordHash
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    event,
    select,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    sessionmaker,
)
from sqlalchemy.pool import StaticPool

from .scanners import DemoScanner


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    secret_key: str = "development-only-change-me-before-sharing"
    database_url: str = "sqlite:///./sentinelops.db"
    access_token_minutes: int = 20
    refresh_token_days: int = 14
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    initial_admin_token: str | None = None


settings = Settings()
connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine_options = {"connect_args": connect_args}
if settings.database_url in ("sqlite://", "sqlite:///:memory:"):
    engine_options["poolclass"] = StaticPool
engine = create_engine(settings.database_url, **engine_options)
if settings.database_url.startswith("sqlite"):

    @event.listens_for(engine, "connect")
    def enable_sqlite_foreign_keys(connection, record):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="developer")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(UTC))


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    digest: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class Repository(Base):
    __tablename__ = "repositories"
    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    branch: Mapped[str] = mapped_column(String(120), default="main")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(UTC))


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[str] = mapped_column(String(20), default="completed")
    mode: Mapped[str] = mapped_column(String(30), default="demo")
    started_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(UTC))
    findings: Mapped[list["Finding"]] = relationship(cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(20), index=True)
    category: Mapped[str] = mapped_column(String(40))
    scanner: Mapped[str] = mapped_column(String(40))
    identifier: Mapped[str | None] = mapped_column(String(40), nullable=True)
    file_path: Mapped[str] = mapped_column(String(300))
    line_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    description: Mapped[str] = mapped_column(Text)
    remediation: Mapped[str] = mapped_column(Text)
    resolved: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(UTC))


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    action: Mapped[str] = mapped_column(String(80))
    resource: Mapped[str] = mapped_column(String(120), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(UTC))


class RegisterIn(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=12, max_length=128)
    admin_token: str | None = Field(default=None, max_length=128)


class RoleUpdateIn(BaseModel):
    role: Literal["admin", "developer", "viewer"]


class LoginIn(BaseModel):
    email: str
    password: str


class RepoIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    url: HttpUrl | None = None
    branch: str = Field(default="main", min_length=1, max_length=120, pattern=r"^[A-Za-z0-9._/-]+$")

    @field_validator("url")
    @classmethod
    def validate_github_url(cls, value):
        if value and (
            value.scheme != "https"
            or value.host not in ("github.com", "www.github.com")
            or value.username
            or value.password
        ):
            raise ValueError(
                "Repository URL must be an HTTPS GitHub URL without embedded credentials"
            )
        return value


class UserOut(BaseModel):
    id: int
    email: str
    role: str
    model_config = ConfigDict(from_attributes=True)


class RepoOut(BaseModel):
    id: int
    name: str
    url: str | None
    branch: str
    model_config = ConfigDict(from_attributes=True)


class FindingOut(BaseModel):
    id: int
    scan_id: int
    title: str
    severity: str
    category: str
    scanner: str
    identifier: str | None
    file_path: str
    line_number: int | None
    description: str
    remediation: str
    resolved: bool
    model_config = ConfigDict(from_attributes=True)


passwords = PasswordHash.recommended()
oauth = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield


app = FastAPI(
    title="SentinelOps API",
    version="0.1.0",
    description="Self-hosted repository security workspace; demo scans are synthetic.",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[x.strip() for x in settings.cors_origins.split(",")],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = (
        "no-store" if request.url.path.startswith("/api") else "no-cache"
    )
    return response


# Small in-memory throttles are defense-in-depth for one process, not a distributed limit.
_attempts: dict[str, list[datetime]] = {}


def throttle(request: Request, key: str, limit: int = 8):
    now = datetime.now(UTC)
    bucket = [t for t in _attempts.get(key, []) if now - t < timedelta(minutes=1)]
    if len(bucket) >= limit:
        raise HTTPException(429, "Too many attempts; retry in a minute.")
    bucket.append(now)
    _attempts[key] = bucket


def db_session() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def token_for(user_id: int, kind: str, expiry: datetime) -> str:
    return jwt.encode(
        {"sub": str(user_id), "type": kind, "exp": expiry},
        settings.secret_key,
        algorithm="HS256",
    )


def issue_access(user: User) -> str:
    return token_for(
        user.id,
        "access",
        datetime.now(UTC) + timedelta(minutes=settings.access_token_minutes),
    )


def audit(db: Session, user_id: int, action: str, resource: str = ""):
    db.add(AuditEvent(user_id=user_id, action=action, resource=resource))
    db.commit()


def current_user(token: str = Depends(oauth), db: Session = Depends(db_session)) -> User:
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=["HS256"])
        if payload.get("type") != "access":
            raise ValueError("wrong token type")
        user = db.get(User, int(payload["sub"]))
    except (jwt.PyJWTError, ValueError, KeyError, TypeError):
        raise HTTPException(
            401,
            "Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user:
        raise HTTPException(401, "Account not found")
    return user


def require_write(user: User):
    if user.role not in ("developer", "admin"):
        raise HTTPException(403, "Read-only account")


def owned_repo(db: Session, user: User, repo_id: int) -> Repository:
    repo = db.scalar(
        select(Repository).where(Repository.id == repo_id, Repository.owner_id == user.id)
    )
    if not repo:
        raise HTTPException(404, "Repository not found")
    return repo


def refresh_payload(db: Session, user: User):
    raw = token_urlsafe(40)
    digest = sha256(raw.encode()).hexdigest()
    expires = datetime.now(UTC) + timedelta(days=settings.refresh_token_days)
    db.add(RefreshToken(user_id=user.id, digest=digest, expires_at=expires))
    db.commit()
    return {
        "access_token": issue_access(user),
        "refresh_token": raw,
        "token_type": "bearer",
    }


def finding_rows(db: Session, repo_id: int):
    rows = db.scalars(
        select(Finding).join(Scan).where(Scan.repository_id == repo_id).order_by(Finding.id.desc())
    ).all()
    unique = {}
    for row in rows:
        unique.setdefault((row.category, row.file_path, row.identifier or row.title), row)
    return list(unique.values())


def risk_score(findings: list[FindingOut | Finding]) -> int:
    penalties = {"critical": 25, "high": 12, "medium": 5, "low": 1}
    return max(
        0,
        100
        - min(
            100,
            sum(penalties.get(f.severity.lower(), 0) for f in findings if not f.resolved),
        ),
    )


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/ready")
def ready(db: Session = Depends(db_session)):
    db.execute(select(User.id).limit(1))
    return {"status": "ready"}


@app.post("/api/auth/register", response_model=UserOut, status_code=201)
def register(body: RegisterIn, request: Request, db: Session = Depends(db_session)):
    throttle(request, "register:" + (request.client.host if request.client else "unknown"), 5)
    email = body.email.strip().lower()
    if "@" not in email:
        raise HTTPException(422, "Enter a valid email address")
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(409, "Email is already registered")
    role = "developer"
    if (
        body.admin_token
        and settings.initial_admin_token
        and compare_digest(body.admin_token, settings.initial_admin_token)
    ):
        existing_admin = db.scalar(select(User.id).where(User.role == "admin").limit(1))
        if existing_admin is not None:
            raise HTTPException(409, "Initial administrator has already been provisioned")
        role = "admin"
    user = User(email=email, password_hash=passwords.hash(body.password), role=role)
    db.add(user)
    db.commit()
    db.refresh(user)
    audit(db, user.id, "account.registered")
    return user


@app.post("/api/auth/login")
def login(body: LoginIn, request: Request, db: Session = Depends(db_session)):
    email = body.email.strip().lower()
    throttle(request, "login:" + (request.client.host if request.client else "unknown"), 8)
    user = db.scalar(select(User).where(User.email == email))
    if not user or not passwords.verify(body.password, user.password_hash):
        raise HTTPException(401, "Invalid email or password")
    audit(db, user.id, "account.login")
    return refresh_payload(db, user)


@app.post("/api/auth/refresh")
def refresh(body: dict, db: Session = Depends(db_session)):
    raw = body.get("refresh_token", "")
    if not isinstance(raw, str) or len(raw) > 256:
        raise HTTPException(401, "Invalid refresh token")
    digest = sha256(raw.encode()).hexdigest()
    row = db.scalar(
        select(RefreshToken).where(RefreshToken.digest == digest, RefreshToken.revoked.is_(False))
    )
    if not row or row.expires_at.replace(tzinfo=UTC) <= datetime.now(UTC):
        raise HTTPException(401, "Invalid or expired refresh token")
    row.revoked = True
    user = db.get(User, row.user_id)
    db.commit()
    return refresh_payload(db, user)


@app.post("/api/auth/logout", status_code=204)
def logout(body: dict, user: User = Depends(current_user), db: Session = Depends(db_session)):
    rows = db.scalars(
        select(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.revoked.is_(False))
    ).all()
    for row in rows:
        row.revoked = True
    db.commit()
    audit(db, user.id, "account.logout")
    return Response(status_code=204)


@app.get("/api/auth/me", response_model=UserOut)
def me(user: User = Depends(current_user)):
    return user


def require_admin(user: User):
    if user.role != "admin":
        raise HTTPException(403, "Administrator role required")


@app.get("/api/admin/users", response_model=list[UserOut])
def admin_users(user: User = Depends(current_user), db: Session = Depends(db_session)):
    require_admin(user)
    return db.scalars(select(User).order_by(User.id)).all()


@app.patch("/api/admin/users/{target_id}/role", response_model=UserOut)
def update_user_role(
    target_id: int,
    body: RoleUpdateIn,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    require_admin(user)
    target = db.get(User, target_id)
    if not target:
        raise HTTPException(404, "User not found")
    target.role = body.role
    db.commit()
    db.refresh(target)
    audit(db, user.id, "account.role_changed", f"{target.id}:{target.role}")
    return target


@app.get("/api/repositories", response_model=list[RepoOut])
def repositories(user: User = Depends(current_user), db: Session = Depends(db_session)):
    return db.scalars(
        select(Repository).where(Repository.owner_id == user.id).order_by(Repository.id.desc())
    ).all()


@app.post("/api/repositories", response_model=RepoOut, status_code=201)
def add_repository(
    body: RepoIn, user: User = Depends(current_user), db: Session = Depends(db_session)
):
    require_write(user)
    repo = Repository(
        owner_id=user.id,
        name=body.name.strip(),
        url=str(body.url) if body.url else None,
        branch=body.branch,
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)
    audit(db, user.id, "repository.added", str(repo.id))
    return repo


@app.delete("/api/repositories/{repo_id}", status_code=204)
def delete_repository(
    repo_id: int, user: User = Depends(current_user), db: Session = Depends(db_session)
):
    require_write(user)
    repo = owned_repo(db, user, repo_id)
    db.delete(repo)
    db.commit()
    audit(db, user.id, "repository.deleted", str(repo_id))
    return Response(status_code=204)


@app.post("/api/repositories/{repo_id}/scans", status_code=201)
def start_scan(
    repo_id: int,
    request: Request,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    require_write(user)
    throttle(request, f"scan:{user.id}", 20)
    repo = owned_repo(db, user, repo_id)
    scan = Scan(repository_id=repo.id, mode="demo", status="completed")
    scan.findings = [Finding(**item) for item in DemoScanner().scan(repo)]
    db.add(scan)
    db.commit()
    db.refresh(scan)
    audit(db, user.id, "scan.demo_completed", str(scan.id))
    return {
        "id": scan.id,
        "repository_id": repo.id,
        "status": scan.status,
        "mode": "demo",
        "notice": "Synthetic demonstration results; no repository was scanned.",
    }


@app.get("/api/repositories/{repo_id}/scans")
def list_scans(repo_id: int, user: User = Depends(current_user), db: Session = Depends(db_session)):
    repo = owned_repo(db, user, repo_id)
    scans = db.scalars(
        select(Scan).where(Scan.repository_id == repo.id).order_by(Scan.id.desc())
    ).all()
    return [
        {
            "id": s.id,
            "status": s.status,
            "mode": s.mode,
            "started_at": s.started_at.isoformat(),
            "finding_count": len(s.findings),
        }
        for s in scans
    ]


@app.get("/api/repositories/{repo_id}/findings", response_model=list[FindingOut])
def list_findings(
    repo_id: int,
    severity: str | None = None,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    repo = owned_repo(db, user, repo_id)
    rows = finding_rows(db, repo.id)
    if severity:
        rows = [f for f in rows if f.severity.lower() == severity.lower()]
    return rows


@app.get("/api/repositories/{repo_id}/summary")
def summary(repo_id: int, user: User = Depends(current_user), db: Session = Depends(db_session)):
    repo = owned_repo(db, user, repo_id)
    rows = finding_rows(db, repo.id)
    counts = {
        s: sum(1 for f in rows if f.severity == s and not f.resolved)
        for s in ("critical", "high", "medium", "low")
    }
    scans = db.scalars(select(Scan).where(Scan.repository_id == repo.id)).all()
    return {
        "repository": repo.name,
        "score": risk_score(rows),
        "open_findings": sum(counts.values()),
        "severity": counts,
        "scans": len(scans),
        "mode": "demo",
    }


@app.patch("/api/findings/{finding_id}")
def resolve_finding(
    finding_id: int,
    body: dict,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    require_write(user)
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found")
    scan = db.get(Scan, finding.scan_id)
    owned_repo(db, user, scan.repository_id)
    resolved = body.get("resolved")
    if not isinstance(resolved, bool):
        raise HTTPException(422, "resolved must be boolean")
    finding.resolved = resolved
    db.commit()
    audit(db, user.id, "finding.status_changed", str(finding_id))
    return {"id": finding.id, "resolved": finding.resolved}


@app.get("/api/findings/{finding_id}/guidance")
def guidance(
    finding_id: int,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found")
    scan = db.get(Scan, finding.scan_id)
    repo = owned_repo(db, user, scan.repository_id)
    return {
        "mode": "deterministic-fallback",
        "finding": finding.title,
        "repository": repo.name,
        "explanation": finding.description,
        "impact": f"A {finding.severity} {finding.category} issue may increase exposure if confirmed in real source.",
        "priority": finding.severity,
        "remediation": finding.remediation,
        "notice": "Guidance is based on synthetic demo metadata; verify against the actual code and scanner output.",
    }


@app.get("/api/audit")
def audit_log(user: User = Depends(current_user), db: Session = Depends(db_session)):
    events = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.user_id == user.id)
        .order_by(AuditEvent.id.desc())
        .limit(100)
    ).all()
    return [
        {
            "id": e.id,
            "action": e.action,
            "resource": e.resource,
            "created_at": e.created_at.isoformat(),
        }
        for e in events
    ]


@app.get("/api/repositories/{repo_id}/reports/{format}")
def report(
    repo_id: int,
    format: str,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    repo = owned_repo(db, user, repo_id)
    rows = finding_rows(db, repo.id)
    if format == "json":
        return {
            "repository": repo.name,
            "mode": "demo",
            "score": risk_score(rows),
            "findings": [FindingOut.model_validate(f).model_dump() for f in rows],
        }
    if format == "csv":
        import csv
        import io

        stream = io.StringIO()
        writer = csv.writer(stream)
        writer.writerow(
            [
                "id",
                "severity",
                "category",
                "scanner",
                "identifier",
                "file_path",
                "line_number",
                "title",
                "resolved",
            ]
        )
        for f in rows:
            writer.writerow(
                [
                    f.id,
                    f.severity,
                    f.category,
                    f.scanner,
                    f.identifier,
                    f.file_path,
                    f.line_number,
                    f.title,
                    f.resolved,
                ]
            )
        return Response(
            stream.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="sentinelops-{repo.id}.csv"'},
        )
    if format == "sarif":
        results = []
        for f in rows:
            results.append(
                {
                    "ruleId": f.identifier or f.category,
                    "level": {
                        "critical": "error",
                        "high": "error",
                        "medium": "warning",
                        "low": "note",
                    }.get(f.severity, "warning"),
                    "message": {"text": f"[DEMO] {f.title}: {f.description}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": f.line_number or 1},
                            }
                        }
                    ],
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "SentinelOps demo fixture"}},
                    "results": results,
                }
            ],
        }
    raise HTTPException(404, "Report format must be json, csv, or sarif")
