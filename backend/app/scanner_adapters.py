"""Bounded adapters for local security scanner binaries.

Adapters only inspect an already-authorized local directory. They never clone a
repository, invoke a shell, or execute repository files. The directory's own
scanner configuration may still affect scanner behavior; callers should use a
trusted, isolated checkout when scanning untrusted content.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class ScannerUnavailable(RuntimeError):
    """The requested scanner executable is not installed."""


class ScannerExecutionError(RuntimeError):
    """A scanner failed, timed out, or returned an invalid report."""


class ScanOutputLimitExceeded(ScannerExecutionError):
    """A scanner produced more output than the configured maximum."""


@dataclass(frozen=True)
class ScannerSpec:
    executable: str
    arguments: tuple[str, ...]


def scanner_command(scanner: str, source: Path) -> ScannerSpec:
    """Return fixed argument vectors; user input is never interpreted by a shell."""
    if scanner == "gitleaks":
        return ScannerSpec(
            "gitleaks",
            (
                "dir",
                "--no-banner",
                "--no-color",
                "--redact=100",
                "--report-format",
                "json",
                "--report-path",
                "-",
                str(source),
            ),
        )
    if scanner == "trivy":
        return ScannerSpec(
            "trivy",
            (
                "fs",
                "--format",
                "json",
                "--scanners",
                "vuln,misconfig,secret",
                "--timeout",
                "2m",
                str(source),
            ),
        )
    if scanner == "semgrep":
        return ScannerSpec(
            "semgrep",
            ("scan", "--json", "--config", "p/security-audit", "--no-git-ignore", str(source)),
        )
    raise ValueError(f"Unsupported scanner: {scanner}")


def generate_sbom(
    source_dir: str | Path,
    *,
    timeout_seconds: int = 120,
    max_output_bytes: int = 16 * 1024 * 1024,
) -> dict[str, Any]:
    """Generate a bounded CycloneDX SBOM from an authorized local directory."""
    if not 1 <= timeout_seconds <= 600:
        raise ValueError("timeout_seconds must be between 1 and 600")
    if not 1024 <= max_output_bytes <= 64 * 1024 * 1024:
        raise ValueError("max_output_bytes must be between 1 KiB and 64 MiB")
    source = _authorized_directory(source_dir)
    _reject_symlink_escape(source)
    executable = shutil.which("trivy")
    if not executable:
        raise ScannerUnavailable("trivy is not installed")
    # Trivy writes to stdout by default; omitting --output avoids creating a
    # report file inside the read-only application image.
    command = [executable, "fs", "--format", "cyclonedx", "--quiet", str(source)]
    return_code, captured = _run_bounded(command, timeout_seconds, max_output_bytes)
    if return_code != 0:
        raise ScannerExecutionError(f"trivy SBOM generation exited with status {return_code}")
    try:
        report = json.loads(captured.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ScannerExecutionError("trivy emitted an invalid CycloneDX report") from exc
    if not isinstance(report, dict) or report.get("bomFormat") != "CycloneDX":
        raise ScannerExecutionError("trivy emitted an invalid CycloneDX report")
    return report


def _authorized_directory(source_dir: str | Path) -> Path:
    try:
        path = Path(source_dir).expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError("Source must be an existing local directory") from exc
    if not path.is_dir():
        raise ValueError("Source must be an existing local directory")
    return path


def _reject_symlink_escape(source: Path, *, max_entries: int = 200_000) -> None:
    """Reject symlinks that would make a scanner read outside the authorized tree."""
    entries = 0
    for root, directories, files in os.walk(source, followlinks=False):
        for name in (*directories, *files):
            entries += 1
            if entries > max_entries:
                raise ValueError("Repository contains too many filesystem entries to scan safely")
            candidate = Path(root, name)
            if candidate.is_symlink():
                resolved = candidate.resolve(strict=False)
                if resolved != source and source not in resolved.parents:
                    raise ValueError(
                        "Repository contains a symlink outside its authorized directory"
                    )


def _run_bounded(
    command: list[str], timeout_seconds: int, max_output_bytes: int
) -> tuple[int, bytes]:
    """Run a tool without a shell and cap combined stdout/stderr memory use."""
    proc = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        env={
            key: value
            for key, value in os.environ.items()
            if key in {"PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP", "HOME", "USERPROFILE"}
        },
    )
    output = {"stdout": bytearray(), "stderr": bytearray()}
    output_lock = threading.Lock()
    overflow = threading.Event()

    def drain(stream, name):
        while chunk := stream.read(65536):
            with output_lock:
                if sum(map(len, output.values())) + len(chunk) > max_output_bytes:
                    overflow.set()
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    return
                output[name].extend(chunk)

    readers = [
        threading.Thread(target=drain, args=(proc.stdout, "stdout"), daemon=True),
        threading.Thread(target=drain, args=(proc.stderr, "stderr"), daemon=True),
    ]
    for reader in readers:
        reader.start()
    try:
        return_code = proc.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        proc.kill()
        proc.wait()
        raise ScannerExecutionError("Scanner exceeded its time limit") from exc
    finally:
        for reader in readers:
            reader.join(timeout=2)
    if overflow.is_set():
        raise ScanOutputLimitExceeded("Scanner output exceeded the configured limit")
    # Reports are stdout; stderr is retained only to enforce the aggregate bound.
    return return_code, bytes(output["stdout"])


def scan_directory(
    scanner: str,
    source_dir: str | Path,
    *,
    timeout_seconds: int = 120,
    max_output_bytes: int = 8 * 1024 * 1024,
) -> list[dict[str, Any]]:
    """Execute an installed scanner against an authorized local source tree.

    Scanner finding exit codes (1) are treated as normal. Any other non-zero
    exit, timeout, missing binary, or malformed JSON is surfaced as an error.
    """
    if not 1 <= timeout_seconds <= 600:
        raise ValueError("timeout_seconds must be between 1 and 600")
    if not 1024 <= max_output_bytes <= 64 * 1024 * 1024:
        raise ValueError("max_output_bytes must be between 1 KiB and 64 MiB")
    source = _authorized_directory(source_dir)
    _reject_symlink_escape(source)
    spec = scanner_command(scanner, source)
    executable = shutil.which(spec.executable)
    if not executable:
        raise ScannerUnavailable(f"{spec.executable} is not installed")
    return_code, captured = _run_bounded(
        [executable, *spec.arguments], timeout_seconds, max_output_bytes
    )
    text = captured.decode("utf-8", errors="replace")
    report_start = text.find("[") if scanner == "gitleaks" else text.find("{")
    if report_start < 0:
        raise ScannerExecutionError(f"{scanner} did not emit a JSON report")
    else:
        try:
            parsed = json.loads(text[report_start:])
        except json.JSONDecodeError as exc:
            raise ScannerExecutionError(f"{scanner} emitted malformed JSON") from exc
    if return_code not in (0, 1):
        raise ScannerExecutionError(f"{scanner} exited with status {return_code}")
    return normalize_report(scanner, parsed, source)


def normalize_report(scanner: str, report: Any, source: Path) -> list[dict[str, Any]]:
    """Translate Gitleaks, Trivy, and Semgrep reports into the app finding shape."""
    if scanner == "gitleaks":
        return [_gitleaks_finding(row, source) for row in _as_rows(report)]
    if scanner == "semgrep":
        return [_semgrep_finding(row, source) for row in _as_rows(report.get("results", []))]
    if scanner == "trivy":
        findings: list[dict[str, Any]] = []
        for result in report.get("Results", []) if isinstance(report, dict) else []:
            target = str(result.get("Target", ""))
            for vuln in result.get("Vulnerabilities", []) or []:
                findings.append(_trivy_vulnerability(vuln, target, source))
            for misconfig in result.get("Misconfigurations", []) or []:
                findings.append(_trivy_misconfiguration(misconfig, target, source))
            for secret in result.get("Secrets", []) or []:
                # Omit Match/Code entirely; reports must never persist secret material.
                findings.append(_trivy_secret(secret, target, source))
        for vuln in report.get("Vulnerabilities", []) if isinstance(report, dict) else []:
            findings.append(_trivy_vulnerability(vuln, "", source))
        return findings
    raise ValueError(f"Unsupported scanner: {scanner}")


def _as_rows(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [row for row in value if isinstance(row, dict)]


def _path(source: Path, raw: Any) -> str:
    value = str(raw or "").replace("\\", "/")
    try:
        candidate = Path(value)
        absolute = candidate if candidate.is_absolute() else source / candidate
        return absolute.resolve(strict=False).relative_to(source).as_posix()
    except (OSError, ValueError, RuntimeError):
        # Never expose host paths or traversal attempts in persisted results.
        return Path(value).name[:300] or "unknown"


def _severity(value: Any) -> str:
    key = str(value or "unknown").lower()
    return key if key in {"critical", "high", "medium", "low", "info", "unknown"} else "unknown"


def _finding(
    *,
    scanner: str,
    title: Any,
    severity: Any,
    category: str,
    identifier: Any,
    path: Any,
    line: Any,
    description: Any,
    remediation: Any,
    source: Path,
) -> dict[str, Any]:
    try:
        line_number = int(line) if line is not None else None
    except (ValueError, TypeError):
        line_number = None
    return {
        "title": str(title or "Security finding")[:200],
        "severity": _severity(severity),
        "category": category[:40],
        "scanner": scanner[:40],
        "identifier": str(identifier)[:40] if identifier else None,
        "file_path": _path(source, path),
        "line_number": line_number if line_number and line_number > 0 else None,
        "description": str(description or "")[:4000],
        "remediation": str(
            remediation or "Review the finding and apply the vendor's recommended fix."
        )[:4000],
    }


def _gitleaks_finding(row: dict[str, Any], source: Path) -> dict[str, Any]:
    rule = row.get("RuleID") or "secret-detected"
    # Never include Match, Secret, or Line: these may contain credentials.
    return _finding(
        scanner="gitleaks",
        title=f"Potential exposed secret ({rule})",
        severity="high",
        category="secret",
        identifier=rule,
        path=row.get("File"),
        line=row.get("StartLine"),
        description=f"Gitleaks detected a secret pattern ({rule}). Secret contents were discarded.",
        remediation="Revoke and rotate the credential, remove it from current files and history, then use a managed secret store.",
        source=source,
    )


def _trivy_vulnerability(row: dict[str, Any], target: str, source: Path) -> dict[str, Any]:
    package = row.get("PkgName") or "dependency"
    vuln_id = row.get("VulnerabilityID")
    fixed = row.get("FixedVersion")
    return _finding(
        scanner="trivy",
        title=f"{package}: {row.get('Title') or vuln_id or 'vulnerable dependency'}",
        severity=row.get("Severity"),
        category="dependency",
        identifier=vuln_id,
        path=target,
        line=None,
        description=row.get("Description")
        or f"{package} is affected by {vuln_id or 'a known vulnerability'}.",
        remediation=f"Upgrade {package} to {fixed}."
        if fixed
        else f"Review the advisory for {package} and apply an available fix.",
        source=source,
    )


def _trivy_misconfiguration(row: dict[str, Any], target: str, source: Path) -> dict[str, Any]:
    return _finding(
        scanner="trivy",
        title=row.get("Title"),
        severity=row.get("Severity"),
        category="misconfiguration",
        identifier=row.get("ID"),
        path=target,
        line=(row.get("CauseMetadata") or {}).get("StartLine"),
        description=row.get("Message") or row.get("Description"),
        remediation=row.get("Resolution"),
        source=source,
    )


def _trivy_secret(row: dict[str, Any], target: str, source: Path) -> dict[str, Any]:
    return _finding(
        scanner="trivy",
        title=row.get("Title") or "Potential exposed secret",
        severity=row.get("Severity") or "high",
        category="secret",
        identifier=row.get("RuleID"),
        path=row.get("Target") or target,
        line=row.get("StartLine"),
        description="Trivy detected a secret pattern. Secret contents were discarded.",
        remediation="Revoke and rotate the credential, remove it from current files and history, then use a managed secret store.",
        source=source,
    )


def _semgrep_finding(row: dict[str, Any], source: Path) -> dict[str, Any]:
    extra = row.get("extra") if isinstance(row.get("extra"), dict) else {}
    metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
    severity = str(extra.get("severity") or "medium").lower()
    severity = {"error": "high", "warning": "medium", "info": "low"}.get(severity, severity)
    cwe = metadata.get("cwe")
    if isinstance(cwe, list):
        cwe = cwe[0] if cwe else None
    return _finding(
        scanner="semgrep",
        title=extra.get("message") or row.get("check_id"),
        severity=severity,
        category="sast",
        identifier=cwe or row.get("check_id"),
        path=row.get("path"),
        line=(row.get("start") or {}).get("line"),
        description=extra.get("message") or "Static analysis detected a potential security issue.",
        remediation=metadata.get("fix") or "Review the rule guidance and update the affected code.",
        source=source,
    )
