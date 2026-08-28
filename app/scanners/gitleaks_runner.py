"""Gitleaks Secret Detection Runner."""

import json
import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List

logger = logging.getLogger("gatekeeper.scanners.gitleaks")


class GitleaksRunner:
    """Wrapper for executing Gitleaks and parsing secret findings."""

    def __init__(self, binary_path: str = "gitleaks"):
        self.binary_path = binary_path

    def is_available(self) -> bool:
        """Check if gitleaks binary exists in PATH."""
        return shutil.which(self.binary_path) is not None

    def scan(self, target_dir: str, report_output_path: str | None = None) -> List[Dict[str, Any]]:
        """
        Execute Gitleaks detection on the target directory.

        Command: gitleaks detect --source <dir> --report-path <path> --report-format json --no-git --exit-code 0
        """
        target_path = Path(target_dir).resolve()
        if not target_path.exists():
            raise FileNotFoundError(f"Target scan directory does not exist: {target_dir}")

        if report_output_path is None:
            report_path = target_path / ".gitleaks_report.json"
        else:
            report_path = Path(report_output_path).resolve()

        if not self.is_available():
            logger.info("gitleaks CLI not in PATH. Running built-in Python Native Secret Detection Engine...")
            if report_path.exists():
                return self._read_and_parse_report(report_path, target_path)
            return self._builtin_native_secret_scan(target_path)

        cmd = [
            self.binary_path,
            "detect",
            "--source",
            str(target_path),
            "--report-path",
            str(report_path),
            "--report-format",
            "json",
            "--no-git",
            "--exit-code",
            "0",
        ]

        logger.info("Executing Gitleaks: %s", " ".join(cmd))
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=180,
            )
            if result.returncode != 0:
                logger.warning("Gitleaks exited with code %d: %s", result.returncode, result.stderr)
        except subprocess.TimeoutExpired:
            logger.error("Gitleaks scan timed out after 180 seconds on %s", target_dir)
            return []
        except Exception as exc:
            logger.error("Error executing Gitleaks on %s: %s", target_dir, exc)
            return []

        return self._read_and_parse_report(report_path, target_path)

    def _read_and_parse_report(self, report_path: Path, base_dir: Path) -> List[Dict[str, Any]]:
        """Read report JSON file and normalize findings."""
        if not report_path.exists():
            logger.info("No Gitleaks report file generated (no secrets detected)")
            return []

        try:
            content = report_path.read_text(encoding="utf-8").strip()
            if not content:
                return []
            raw_findings = json.loads(content)
            if not isinstance(raw_findings, list):
                raw_findings = [raw_findings]
            return self.parse_findings(raw_findings, base_dir=str(base_dir))
        except Exception as exc:
            logger.error("Failed to parse Gitleaks report %s: %s", report_path, exc)
            return []

    @classmethod
    def parse_findings(cls, raw_findings: List[Dict[str, Any]], base_dir: str | None = None) -> List[Dict[str, Any]]:
        """
        Normalize raw Gitleaks findings into standard GateKeeper finding format.

        Format:
        {
            "type": "SECRET",
            "rule_id": str,
            "description": str,
            "file": str,
            "line": int,
            "end_line": int,
            "secret_match": str,
            "severity": "CRITICAL"
        }
        """
        normalized: List[Dict[str, Any]] = []
        base_path = Path(base_dir).resolve() if base_dir else None

        for item in raw_findings:
            if not isinstance(item, dict):
                continue

            file_raw = item.get("File") or item.get("file") or ""
            file_path_obj = Path(file_raw)
            if base_path and file_path_obj.is_absolute():
                try:
                    rel_file = str(file_path_obj.relative_to(base_path)).replace("\\", "/")
                except ValueError:
                    rel_file = str(file_path_obj).replace("\\", "/")
            else:
                rel_file = str(file_raw).replace("\\", "/")

            start_line = item.get("StartLine") or item.get("start_line") or item.get("line") or 1
            end_line = item.get("EndLine") or item.get("end_line") or start_line
            secret_val = item.get("Secret") or item.get("secret") or item.get("Match") or item.get("match") or ""
            rule_id = item.get("RuleID") or item.get("rule_id") or "generic-secret"
            description = item.get("Description") or item.get("description") or f"Hardcoded secret detected: {rule_id}"

            # Redact middle of secret if long for safe display
            secret_preview = secret_val
            if len(secret_val) > 10:
                secret_preview = f"{secret_val[:4]}...{secret_val[-4:]}"

            finding = {
                "type": "SECRET",
                "rule_id": str(rule_id),
                "description": str(description),
                "file": rel_file,
                "line": int(start_line),
                "end_line": int(end_line),
                "secret_match": secret_preview,
                "raw_secret": str(secret_val),
                "severity": "CRITICAL",
            }
            normalized.append(finding)

        return normalized

    def _builtin_native_secret_scan(self, base_dir: Path) -> List[Dict[str, Any]]:
        """Native regex secret detector when standalone Gitleaks CLI binary is missing."""
        import re

        patterns = [
            ("aws-access-key", r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}", "AWS Access Key ID"),
            ("aws-secret-key", r"(?i)aws[_\-]?(?:secret)?[_\-]?(?:access)?[_\-]?(?:key)?\s*=\s*['\"]([0-9a-zA-Z/+]{40})['\"]", "AWS Secret Access Key"),
            ("stripe-api-key", r"(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,}", "Stripe API Secret Key"),
            ("github-pat", r"gh[pousr]_[A-Za-z0-9_]{36,}", "GitHub Personal Access Token"),
            ("google-api-key", r"AIzaSy[0-9A-Za-z\-_]{33}", "Google API Key"),
            ("generic-api-key", r"(?i)(?:api[_\-]?(?:key|token|secret)|access[_\-]?(?:token|secret)|auth[_\-]?(?:token|secret))\s*=\s*['\"]([a-zA-Z0-9_\-\.\/\+]{16,})['\"]", "Generic API Key/Token"),
            ("private-key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "Unencrypted Private Key"),
        ]

        raw_findings = []
        ignore_dirs = {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache"}

        for root, dirs, files in os.walk(base_dir):
            dirs[:] = [d for d in dirs if d not in ignore_dirs]
            for file in files:
                file_path = Path(root) / file
                try:
                    content = file_path.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue

                for line_no, line in enumerate(content.splitlines(), start=1):
                    for rule_id, regex, desc in patterns:
                        match = re.search(regex, line)
                        if match:
                            secret_str = match.group(1) if match.groups() else match.group(0)
                            raw_findings.append({
                                "RuleID": rule_id,
                                "Description": desc,
                                "File": str(file_path.relative_to(base_dir)).replace("\\", "/"),
                                "StartLine": line_no,
                                "EndLine": line_no,
                                "Secret": secret_str,
                            })

        return self.parse_findings(raw_findings, base_dir=str(base_dir))
