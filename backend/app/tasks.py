"""Celery tasks for bounded repository scans."""

import json
from datetime import UTC, datetime, timedelta

from celery import Celery
from sqlalchemy import select

from .main import Finding, Notification, Repository, Scan, ScanSchedule, SessionLocal, settings
from .notification_adapters import send_notification
from .scanners import DemoScanner

celery_app = Celery("sentinelops", broker=settings.redis_url)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    task_track_started=True,
    worker_prefetch_multiplier=1,
    task_soft_time_limit=600,
    task_time_limit=660,
    worker_max_tasks_per_child=20,
    beat_schedule={
        "dispatch-scheduled-scans-every-minute": {
            "task": "sentinelops.dispatch_scheduled_scans",
            "schedule": 60.0,
        }
    },
)


@celery_app.task(name="sentinelops.execute_scan", bind=True, acks_late=True)
def execute_scan(self, scan_id: int) -> dict:
    from .scanner_adapters import (
        ScannerExecutionError,
        ScannerUnavailable,
        generate_sbom,
        scan_directory,
    )

    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if scan is None or scan.status == "cancelled":
            return {"status": "cancelled"}
        repo = db.get(Repository, scan.repository_id)
        if repo is None:
            scan.status = "failed"
            scan.error = "Repository record is no longer available"
            db.commit()
            return {"status": scan.status}
        scan.status = "running"
        scan.progress = 1
        db.commit()
        sbom_output = None
        try:
            if scan.mode == "demo":
                results = DemoScanner().scan(repo)
            elif scan.mode == "sbom":
                if not repo.source_path:
                    raise ValueError("Repository has no authorized local source directory")
                sbom_output = json.dumps(generate_sbom(repo.source_path), separators=(",", ":"))
                results = []
            else:
                if not repo.source_path:
                    raise ValueError("Repository has no authorized local source directory")
                scanners = [
                    name.strip() for name in settings.scanner_list.split(",") if name.strip()
                ]
                if not scanners:
                    raise ValueError("No real scanner adapters are configured")
                results = []
                for index, scanner in enumerate(scanners):
                    db.refresh(scan)
                    if scan.cancel_requested:
                        scan.status = "cancelled"
                        db.commit()
                        return {"status": scan.status}
                    results.extend(scan_directory(scanner, repo.source_path, timeout_seconds=120))
                    scan.progress = int(((index + 1) / len(scanners)) * 90)
                    db.commit()
                    if len(results) > 10000:
                        raise ValueError("Scan produced more than 10,000 findings")

            db.refresh(scan)
            if scan.cancel_requested:
                scan.status = "cancelled"
                db.commit()
                return {"status": scan.status}
            if sbom_output is not None:
                scan.sbom_json = sbom_output
            seen = set()
            for result in results:
                key = (
                    result.get("category"),
                    result.get("file_path"),
                    result.get("identifier") or result.get("title"),
                )
                if key in seen:
                    continue
                seen.add(key)
                scan.findings.append(Finding(**result))
            scan.status = "completed"
            scan.progress = 100
            scan.error = None
            db.commit()
            notification = Notification(
                user_id=repo.owner_id,
                title="Software bill of materials generated"
                if scan.mode == "sbom"
                else "Repository scan completed",
                body=f"{repo.name}: CycloneDX SBOM is ready."
                if scan.mode == "sbom"
                else f"{repo.name}: {len(seen)} findings recorded ({scan.mode} mode).",
            )
            db.add(notification)
            db.commit()
            send_notification(
                settings.notification_webhook_url, notification.title, notification.body
            )
            return {"status": scan.status, "finding_count": len(seen)}
        except (ScannerExecutionError, ScannerUnavailable, ValueError, OSError) as exc:
            scan.status = "failed"
            scan.error = str(exc)[:500]
            db.commit()
            notification = Notification(
                user_id=repo.owner_id,
                title="Repository scan failed",
                body=f"{repo.name}: {scan.error}",
            )
            db.add(notification)
            db.commit()
            send_notification(
                settings.notification_webhook_url, notification.title, notification.body
            )
            return {"status": scan.status, "error": scan.error}
        except Exception:
            scan.status = "failed"
            scan.error = "Unexpected scan execution error"
            db.commit()
            notification = Notification(
                user_id=repo.owner_id,
                title="Repository scan failed",
                body=f"{repo.name}: {scan.error}",
            )
            db.add(notification)
            db.commit()
            send_notification(
                settings.notification_webhook_url, notification.title, notification.body
            )
            raise


@celery_app.task(name="sentinelops.dispatch_scheduled_scans")
def dispatch_scheduled_scans() -> int:
    """Queue due scans; deploy one Celery Beat scheduler to avoid duplicate dispatch."""
    now = datetime.now(UTC).replace(tzinfo=None)
    queued: list[int] = []
    with SessionLocal() as db:
        active = db.scalars(
            select(Scan.id).where(Scan.status.in_(("queued", "running"))).limit(100)
        ).all()
        remaining = 100 - len(active)
        if remaining <= 0:
            return 0
        schedules = db.scalars(
            select(ScanSchedule)
            .where(ScanSchedule.enabled.is_(True), ScanSchedule.next_run_at <= now)
            .limit(remaining)
            .with_for_update(skip_locked=True)
        ).all()
        for schedule in schedules:
            repo = db.get(Repository, schedule.repository_id)
            if repo is None or (schedule.mode == "real" and not repo.source_path):
                schedule.enabled = False
                continue
            scan = Scan(repository_id=repo.id, mode=schedule.mode, status="queued")
            db.add(scan)
            schedule.next_run_at = now + timedelta(hours=schedule.interval_hours)
            db.flush()
            queued.append(scan.id)
        db.commit()
    for scan_id in queued:
        execute_scan.delay(scan_id)
    return len(queued)
