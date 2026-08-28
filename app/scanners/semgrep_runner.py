"""Semgrep SAST Security Scanner Runner."""

import json
import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List

logger = logging.getLogger("gatekeeper.scanners.semgrep")


class SemgrepRunner:
    """Wrapper for executing Semgrep SAST scans and parsing findings."""

    def __init__(self, binary_path: str = "semgrep"):
        self.binary_path = binary_path

    def is_available(self) -> bool:
        """Check if semgrep binary exists in PATH."""
        return shutil.which(self.binary_path) is not None

    def scan(self, target_dir: str, report_output_path: str | None = None) -> List[Dict[str, Any]]:
        """
        Execute Semgrep SAST scan on target directory.

        Command: semgrep scan --config auto --json --output <path> <dir>
        """
        target_path = Path(target_dir).resolve()
        if not target_path.exists():
            raise FileNotFoundError(f"Target scan directory does not exist: {target_dir}")

        if report_output_path is None:
            report_path = target_path / ".semgrep_report.json"
        else:
            report_path = Path(report_output_path).resolve()

        if not self.is_available():
            logger.info("semgrep CLI not in PATH. Running built-in Python Native SAST Engine...")
            if report_path.exists():
                return self._read_and_parse_report(report_path, target_path)
            return self._builtin_native_sast_scan(target_path)

        cmd = [
            self.binary_path,
            "scan",
            "--config",
            "auto",
            "--json",
            "--output",
            str(report_path),
            str(target_path),
        ]

        logger.info("Executing Semgrep: %s", " ".join(cmd))
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=300,
            )
            if result.returncode != 0:
                logger.info("Semgrep completed with exit code %d (findings present or warnings)", result.returncode)
        except subprocess.TimeoutExpired:
            logger.error("Semgrep scan timed out after 300 seconds on %s", target_dir)
            return []
        except Exception as exc:
            logger.error("Error executing Semgrep on %s: %s", target_dir, exc)
            return []

        return self._read_and_parse_report(report_path, target_path)

    def _read_and_parse_report(self, report_path: Path, base_dir: Path) -> List[Dict[str, Any]]:
        """Read Semgrep JSON report and normalize findings."""
        if not report_path.exists():
            logger.info("No Semgrep report file generated at %s", report_path)
            return []

        try:
            content = report_path.read_text(encoding="utf-8").strip()
            if not content:
                return []
            report_data = json.loads(content)
            return self.parse_findings(report_data, base_dir=str(base_dir))
        except Exception as exc:
            logger.error("Failed to parse Semgrep report %s: %s", report_path, exc)
            return []

    @classmethod
    def parse_findings(cls, report_data: Dict[str, Any] | List[Dict[str, Any]], base_dir: str | None = None) -> List[Dict[str, Any]]:
        """
        Normalize Semgrep findings into standard GateKeeper SAST finding format.

        Format:
        {
            "type": "SAST",
            "check_id": str,
            "message": str,
            "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
            "file": str,
            "line": int,
            "end_line": int,
            "code_snippet": str
        }
        """
        normalized: List[Dict[str, Any]] = []
        base_path = Path(base_dir).resolve() if base_dir else None

        results = []
        if isinstance(report_data, dict):
            results = report_data.get("results", [])
        elif isinstance(report_data, list):
            results = report_data

        severity_map = {
            "ERROR": "HIGH",
            "WARNING": "MEDIUM",
            "INFO": "LOW",
            "CRITICAL": "CRITICAL",
            "HIGH": "HIGH",
            "MEDIUM": "MEDIUM",
            "LOW": "LOW",
        }

        for item in results:
            if not isinstance(item, dict):
                continue

            check_id = item.get("check_id") or "semgrep.custom-rule"
            file_raw = item.get("path") or item.get("file") or ""
            file_path_obj = Path(file_raw)

            if base_path and file_path_obj.is_absolute():
                try:
                    rel_file = str(file_path_obj.relative_to(base_path)).replace("\\", "/")
                except ValueError:
                    rel_file = str(file_path_obj).replace("\\", "/")
            else:
                rel_file = str(file_raw).replace("\\", "/")

            extra = item.get("extra", {})
            message = extra.get("message") or item.get("message") or f"Security issue detected by {check_id}"
            raw_severity = extra.get("severity") or item.get("severity") or "WARNING"
            mapped_severity = severity_map.get(str(raw_severity).upper(), "MEDIUM")

            start = item.get("start", {})
            end = item.get("end", {})
            start_line = start.get("line") or item.get("line") or 1
            end_line = end.get("line") or item.get("end_line") or start_line
            lines_snippet = extra.get("lines") or item.get("code_snippet") or ""

            finding = {
                "type": "SAST",
                "check_id": str(check_id),
                "message": str(message).strip(),
                "severity": mapped_severity,
                "file": rel_file,
                "line": int(start_line),
                "end_line": int(end_line),
                "code_snippet": str(lines_snippet).strip(),
            }
            normalized.append(finding)

        return normalized

    def _builtin_native_sast_scan(self, base_dir: Path) -> List[Dict[str, Any]]:
        """Native SAST detector when standalone Semgrep CLI binary is missing."""
        import re

        patterns = [
            (
                "python.lang.security.deserialization.yaml",
                r"yaml\.load\((?!.*Loader\s*=\s*yaml\.SafeLoader)",
                "CRITICAL",
                "Avoid using unsafe yaml.load() without SafeLoader to prevent arbitrary code execution (RCE).",
            ),
            (
                "python.lang.security.audit.sqli",
                r"cursor\.execute\(['\"].*?(?:%s|%d|\{\}).*?['\"]\s*%",
                "HIGH",
                "SQL Injection vulnerability detected: unparameterized query execution.",
            ),
            (
                "python.lang.security.audit.subprocess-shell-true",
                r"subprocess\.(?:Popen|run|call)\(.*shell\s*=\s*True.*\)",
                "HIGH",
                "Command Injection vulnerability: subprocess executed with shell=True and untrusted input.",
            ),
            (
                "python.lang.security.deserialization.pickle",
                r"pickle\.loads?\(",
                "HIGH",
                "Insecure deserialization: avoid using pickle with untrusted data.",
            ),
            (
                "python.lang.security.dangerous-exec",
                r"(?:eval|exec)\([a-zA-Z0-9_\.]+\)",
                "HIGH",
                "Dangerous dynamic code execution function detected.",
            ),
        ]

        raw_findings = []
        ignore_dirs = {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache"}

        for root, dirs, files in os.walk(base_dir):
            dirs[:] = [d for d in dirs if d not in ignore_dirs]
            for file in files:
                if not file.endswith(".py"):
                    continue
                file_path = Path(root) / file
                try:
                    content = file_path.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue

                for line_no, line in enumerate(content.splitlines(), start=1):
                    for check_id, regex, sev, msg in patterns:
                        match = re.search(regex, line)
                        if match:
                            raw_findings.append({
                                "check_id": check_id,
                                "path": str(file_path.relative_to(base_dir)).replace("\\", "/"),
                                "start": {"line": line_no},
                                "end": {"line": line_no},
                                "extra": {
                                    "message": msg,
                                    "severity": sev,
                                    "lines": line.strip(),
                                },
                            })

        return self.parse_findings(raw_findings, base_dir=str(base_dir))
