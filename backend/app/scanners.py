"""Scanner boundary and reproducible synthetic adapter. No repository data is executed or read."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from .main import Repository


class ScannerAdapter(Protocol):
    name: str

    def scan(self, repository: Repository) -> list[dict]: ...


class DemoScanner:
    name = "demo-fixture"

    def scan(self, repository: Repository) -> list[dict]:
        # Static synthetic examples only; the repository argument is deliberately unused.
        return [
            {
                "title": "Hard-coded credential pattern (demonstration)",
                "severity": "critical",
                "category": "secret",
                "scanner": self.name,
                "identifier": "CWE-798",
                "file_path": "examples/config.sample",
                "line_number": 12,
                "description": "Synthetic example representing a credential committed to source. No repository content was inspected.",
                "remediation": "Move credentials to a managed secret store, rotate the exposed value, and scan history.",
            },
            {
                "title": "Unpinned dependency (demonstration)",
                "severity": "high",
                "category": "dependency",
                "scanner": self.name,
                "identifier": "CWE-1104",
                "file_path": "examples/requirements.sample",
                "line_number": 4,
                "description": "Synthetic example of an unbounded dependency declaration; no package database was queried.",
                "remediation": "Pin a reviewed version, check the upstream advisory database, and add an update policy.",
            },
            {
                "title": "Missing secure response header (demonstration)",
                "severity": "medium",
                "category": "misconfiguration",
                "scanner": self.name,
                "identifier": "CWE-693",
                "file_path": "examples/server.sample",
                "line_number": 20,
                "description": "Synthetic configuration finding used to demonstrate the normalized schema.",
                "remediation": "Set an appropriate Content-Security-Policy and validate it against application requirements.",
            },
        ]
