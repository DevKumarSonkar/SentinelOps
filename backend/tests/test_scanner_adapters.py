import json
import sys

import pytest
from app.scanner_adapters import (
    ScannerExecutionError,
    ScanOutputLimitExceeded,
    _reject_symlink_escape,
    _run_bounded,
    generate_sbom,
    normalize_report,
    scan_directory,
)


def test_gitleaks_report_discards_secret_and_normalizes_location(tmp_path):
    result = normalize_report(
        "gitleaks",
        [
            {
                "RuleID": "aws-access-token",
                "File": "src/settings.py",
                "StartLine": 9,
                "Match": "AKIA_SYNTHETIC_SECRET",
                "Secret": "AKIA_SYNTHETIC_SECRET",
                "Line": "key = 'AKIA_SYNTHETIC_SECRET'",
            }
        ],
        tmp_path.resolve(),
    )
    assert len(result) == 1
    assert result[0]["severity"] == "high"
    assert result[0]["category"] == "secret"
    assert result[0]["file_path"] == "src/settings.py"
    assert result[0]["line_number"] == 9
    assert "AKIA_SYNTHETIC_SECRET" not in json.dumps(result)


def test_trivy_vulnerability_and_secret_normalization(tmp_path):
    result = normalize_report(
        "trivy",
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Vulnerabilities": [
                        {
                            "PkgName": "example",
                            "VulnerabilityID": "CVE-2099-1234",
                            "Severity": "HIGH",
                            "FixedVersion": "2.0",
                        }
                    ],
                    "Secrets": [
                        {
                            "RuleID": "generic-api-key",
                            "Title": "API Key",
                            "Severity": "CRITICAL",
                            "Target": "src/config.py",
                            "StartLine": 12,
                            "Match": "synthetic-secret-value",
                        }
                    ],
                }
            ]
        },
        tmp_path.resolve(),
    )
    assert [row["category"] for row in result] == ["dependency", "secret"]
    assert result[0]["identifier"] == "CVE-2099-1234"
    assert result[0]["remediation"] == "Upgrade example to 2.0."
    assert result[1]["file_path"] == "src/config.py"
    assert "synthetic-secret-value" not in json.dumps(result)


def test_semgrep_normalization_and_path_traversal(tmp_path):
    result = normalize_report(
        "semgrep",
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.exec-used",
                    "path": "../../outside.py",
                    "start": {"line": 4},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Avoid dynamic execution",
                        "metadata": {"cwe": ["CWE-95"]},
                    },
                }
            ]
        },
        tmp_path.resolve(),
    )
    assert result[0]["severity"] == "high"
    assert result[0]["identifier"] == "CWE-95"
    assert result[0]["file_path"] == "outside.py"


def test_bounded_runner_limits_output_and_timeout():
    with pytest.raises(ScanOutputLimitExceeded):
        _run_bounded([sys.executable, "-c", "print('x' * 4096)"], 5, 1024)
    with pytest.raises(ScannerExecutionError, match="time limit"):
        _run_bounded([sys.executable, "-c", "import time; time.sleep(3)"], 1, 4096)


def test_scan_requires_existing_local_directory(tmp_path):
    with pytest.raises(ValueError, match="existing local directory"):
        scan_directory("gitleaks", tmp_path / "missing")


def test_generate_sbom_validates_cyclonedx_and_uses_fixed_trivy_command(monkeypatch, tmp_path):
    source = tmp_path.resolve()
    monkeypatch.setattr("app.scanner_adapters.shutil.which", lambda _: "trivy-bin")
    calls = []

    def fake_run(command, timeout, limit):
        calls.append(command)
        return 0, b'{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}'

    monkeypatch.setattr("app.scanner_adapters._run_bounded", fake_run)
    report = generate_sbom(source)
    assert report["bomFormat"] == "CycloneDX"
    assert calls[0][1:7] == ["fs", "--format", "cyclonedx", "--output", "-", "--quiet"]
    assert calls[0][-1] == str(source)


def test_generate_sbom_rejects_non_cyclonedx_output(monkeypatch, tmp_path):
    monkeypatch.setattr("app.scanner_adapters.shutil.which", lambda _: "trivy-bin")
    monkeypatch.setattr("app.scanner_adapters._run_bounded", lambda *args: (0, b'{"Results":[]}'))
    with pytest.raises(ScannerExecutionError, match="invalid CycloneDX"):
        generate_sbom(tmp_path)


def test_symlink_outside_authorized_tree_is_rejected(tmp_path):
    source = tmp_path / "source"
    outside = tmp_path / "outside"
    source.mkdir()
    outside.mkdir()
    try:
        (source / "escape").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation is unavailable on this host")
    with pytest.raises(ValueError, match="outside its authorized directory"):
        _reject_symlink_escape(source.resolve())


def test_scan_uses_fixed_argument_vector_without_shell(monkeypatch, tmp_path):
    source = tmp_path.resolve()
    monkeypatch.setattr("app.scanner_adapters.shutil.which", lambda _: "scanner-bin")
    monkeypatch.setattr(
        "app.scanner_adapters._run_bounded",
        lambda command, timeout, limit: (
            0,
            json.dumps(
                [
                    {
                        "RuleID": "test-rule",
                        "File": "safe.txt",
                        "StartLine": 1,
                        "Secret": "discard-me",
                    }
                ]
            ).encode(),
        ),
    )
    result = scan_directory("gitleaks", source)
    assert result[0]["file_path"] == "safe.txt"
