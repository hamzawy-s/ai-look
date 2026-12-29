
from __future__ import annotations

import asyncio
import json
import math
import re
import shutil
import sys
from pathlib import Path
from typing import List

from core_engine import Finding, Severity


class SASTAdapter:
    """Static source-code scanner using Semgrep and entropy checks."""

    SECRET_PATTERN = re.compile(
        r"""(?P<value>["']([A-Za-z0-9_+/=-]{20,128})["'])"""
    )

    PLACEHOLDERS = {
        "your_secret_key_here",
        "replace_with_secret",
        "example_secret_key",
        "changeme",
        "password123",
    }

    def __init__(self):
        self.rules_path = (
            Path(__file__).parent / "rules" / "sast_rules.yaml"
        )

    @staticmethod
    def calculate_entropy(value: str) -> float:
        if not value:
            return 0.0

        entropy = 0.0
        for character in set(value):
            probability = value.count(character) / len(value)
            entropy -= probability * math.log2(probability)

        return entropy

    def _entropy_findings(self, source: Path) -> List[Finding]:
        findings = []

        files = [source] if source.is_file() else source.rglob("*")

        for file_path in files:
            if not file_path.is_file():
                continue

            if file_path.suffix.lower() not in {
                ".php", ".py", ".js", ".ts", ".java",
                ".json", ".yaml", ".yml", ".env",
            }:
                continue

            try:
                content = file_path.read_text(
                    encoding="utf-8", errors="replace"
                )
            except OSError:
                continue

            for line_number, line in enumerate(content.splitlines(), 1):
                for match in self.SECRET_PATTERN.finditer(line):
                    value = match.group("value")[1:-1]

                    if value.lower() in self.PLACEHOLDERS:
                        continue

                    entropy = self.calculate_entropy(value)

                    if entropy < 4.2:
                        continue

                    findings.append(
                        Finding(
                            type="POTENTIAL_HARDCODED_SECRET",
                            target=str(file_path),
                            parameter="entropy",
                            severity=Severity.MEDIUM,
                            confidence=0.55,
                            source="SAST",
                            evidence=[
                                f"CODE_REFERENCE: {file_path}:{line_number}",
                                "DETECTION: High-entropy string candidate",
                                f"ENTROPY: {entropy:.2f}",
                                "SECRET_VALUE: REDACTED",
                            ],
                            remediation=(
                                "Review the string. If it is a real "
                                "credential, move it to a secure secret store."
                            ),
                            requires_human_review=True,
                        )
                    )

        return findings

    def _get_semgrep_command(self) -> str:
        local_executable = Path(sys.executable).parent / "semgrep.exe"

        if local_executable.exists():
            return str(local_executable)

        executable = shutil.which("semgrep")
        if executable:
            return executable

        raise RuntimeError("Semgrep was not found.")

    async def scan(self, source_path: str) -> List[Finding]:
        source = Path(source_path).resolve()

        if not source.exists():
            raise FileNotFoundError(
                f"Source path does not exist: {source}"
            )

        if not self.rules_path.exists():
            raise FileNotFoundError(
                f"SAST rules not found: {self.rules_path}"
            )

        command = self._get_semgrep_command()

        process = await asyncio.create_subprocess_exec(
            command,
            "--config", str(self.rules_path),
            "--json",
            "--quiet",
            str(source),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        stdout, stderr = await process.communicate()

        if process.returncode not in (0, 1):
            raise RuntimeError(
                f"Semgrep failed: {stderr.decode(errors='replace')}"
            )

        try:
            report = json.loads(stdout.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise RuntimeError("Invalid Semgrep JSON output") from exc

        findings: List[Finding] = []

        severity_map = {
            "ERROR": Severity.HIGH,
            "WARNING": Severity.MEDIUM,
            "INFO": Severity.LOW,
        }

        for result in report.get("results", []):
            extra = result.get("extra", {})
            rule_id = result.get("check_id", "unknown-rule")

            file_path = result.get("path", "unknown")
            line = result.get("start", {}).get("line", 1)

            severity_name = extra.get("severity", "WARNING").upper()
            severity = severity_map.get(
                severity_name, Severity.MEDIUM
            )

            message = extra.get(
                "message", "Potential security issue"
            )

            findings.append(
                Finding(
                    type=rule_id.upper().replace("-", "_"),
                    target=file_path,
                    parameter=rule_id,
                    severity=severity,
                    confidence=0.85,
                    source="SAST",
                    evidence=[
                        f"CODE_REFERENCE: {file_path}:{line}",
                        f"RULE_ID: {rule_id}",
                        f"DESCRIPTION: {message}",
                    ],
                    remediation=(
                        "Review the reported code and apply a secure implementation."
                    ),
                    requires_human_review=True,
                )
            )

        findings.extend(self._entropy_findings(source))

        return findings
