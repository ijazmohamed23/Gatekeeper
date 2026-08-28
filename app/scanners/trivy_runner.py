"""Trivy SCA and CycloneDX SBOM Scanner Runner."""

import json
import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Tuple

logger = logging.getLogger("gatekeeper.scanners.trivy")


class TrivyRunner:
    """Wrapper for executing Trivy SCA vulnerability scanning and CycloneDX SBOM generation."""

    def __init__(self, binary_path: str = "trivy"):
        self.binary_path = binary_path

    def is_available(self) -> bool:
        """Check if trivy binary exists in PATH."""
        return shutil.which(self.binary_path) is not None

    def scan(
        self,
        target_dir: str,
        vuln_report_path: str | None = None,
        sbom_report_path: str | None = None,
    ) -> Dict[str, Any]:
        """
        Execute Trivy SCA scan and CycloneDX SBOM generation on target directory.

        Commands:
        1. trivy fs --format cyclonedx --output <bom.json> <dir>
        2. trivy fs --format json --output <vuln.json> <dir>
        """
        target_path = Path(target_dir).resolve()
        if not target_path.exists():
            raise FileNotFoundError(f"Target scan directory does not exist: {target_dir}")

        if vuln_report_path is None:
            vuln_path = target_path / ".trivy_vulns.json"
        else:
            vuln_path = Path(vuln_report_path).resolve()

        if sbom_report_path is None:
            sbom_path = target_path / ".trivy_sbom_cyclonedx.json"
        else:
            sbom_path = Path(sbom_report_path).resolve()

        if not self.is_available():
            logger.warning("trivy binary not found at '%s'. Returning fallback/parsed report.", self.binary_path)
            vulnerabilities = self._read_vuln_report(vuln_path, target_path)
            sbom = self._read_sbom_report(sbom_path)
            return {"vulnerabilities": vulnerabilities, "sbom": sbom}

        # 1. Generate CycloneDX SBOM
        sbom_cmd = [
            self.binary_path,
            "fs",
            "--format",
            "cyclonedx",
            "--output",
            str(sbom_path),
            str(target_path),
        ]
        logger.info("Executing Trivy SBOM: %s", " ".join(sbom_cmd))
        try:
            subprocess.run(sbom_cmd, capture_output=True, text=True, check=False, timeout=180)
        except Exception as exc:
            logger.error("Failed to generate CycloneDX SBOM: %s", exc)

        # 2. Generate JSON Vulnerabilities Report
        vuln_cmd = [
            self.binary_path,
            "fs",
            "--format",
            "json",
            "--output",
            str(vuln_path),
            str(target_path),
        ]
        logger.info("Executing Trivy SCA Vulnerabilities: %s", " ".join(vuln_cmd))
        try:
            subprocess.run(vuln_cmd, capture_output=True, text=True, check=False, timeout=180)
        except Exception as exc:
            logger.error("Failed to execute Trivy SCA: %s", exc)

        vulnerabilities = self._read_vuln_report(vuln_path, target_path)
        sbom = self._read_sbom_report(sbom_path)
        return {"vulnerabilities": vulnerabilities, "sbom": sbom}

    def _read_vuln_report(self, vuln_path: Path, base_dir: Path) -> List[Dict[str, Any]]:
        """Read and parse Trivy JSON vulnerabilities file."""
        if not vuln_path.exists():
            return []
        try:
            content = vuln_path.read_text(encoding="utf-8").strip()
            if not content:
                return []
            report_data = json.loads(content)
            return self.parse_vulnerabilities(report_data, base_dir=str(base_dir))
        except Exception as exc:
            logger.error("Failed to parse Trivy vuln report %s: %s", vuln_path, exc)
            return []

    def _read_sbom_report(self, sbom_path: Path) -> Dict[str, Any]:
        """Read and return CycloneDX SBOM data."""
        if not sbom_path.exists():
            return {}
        try:
            content = sbom_path.read_text(encoding="utf-8").strip()
            if not content:
                return {}
            return json.loads(content)
        except Exception as exc:
            logger.error("Failed to parse Trivy CycloneDX SBOM %s: %s", sbom_path, exc)
            return {}

    @classmethod
    def parse_vulnerabilities(
        cls,
        report_data: Dict[str, Any] | List[Dict[str, Any]],
        base_dir: str | None = None,
    ) -> List[Dict[str, Any]]:
        """
        Normalize raw Trivy SCA output into standard GateKeeper vulnerability list.

        Format:
        {
            "type": "SCA",
            "pkg_name": str,
            "installed_version": str,
            "fixed_version": str,
            "vuln_id": str,
            "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
            "file": str,
            "title": str,
            "description": str,
            "reachability": "PENDING_ANALYSIS",
            "effective_severity": str,
            "remediation_needed": bool
        }
        """
        normalized: List[Dict[str, Any]] = []
        base_path = Path(base_dir).resolve() if base_dir else None

        results = []
        if isinstance(report_data, dict):
            results = report_data.get("Results", [])
        elif isinstance(report_data, list):
            results = report_data

        for result_item in results:
            if not isinstance(result_item, dict):
                continue

            target_file_raw = result_item.get("Target") or ""
            target_path_obj = Path(target_file_raw)

            if base_path and target_path_obj.is_absolute():
                try:
                    rel_target = str(target_path_obj.relative_to(base_path)).replace("\\", "/")
                except ValueError:
                    rel_target = str(target_path_obj).replace("\\", "/")
            else:
                rel_target = str(target_file_raw).replace("\\", "/")

            vulnerabilities = result_item.get("Vulnerabilities", [])
            if not isinstance(vulnerabilities, list):
                continue

            for vuln in vulnerabilities:
                if not isinstance(vuln, dict):
                    continue

                pkg_name = vuln.get("PkgName") or vuln.get("pkg_name") or "unknown-package"
                installed_ver = vuln.get("InstalledVersion") or vuln.get("installed_version") or ""
                fixed_ver = vuln.get("FixedVersion") or vuln.get("fixed_version") or "N/A"
                vuln_id = vuln.get("VulnerabilityID") or vuln.get("vuln_id") or "CVE-UNKNOWN"
                severity = str(vuln.get("Severity") or vuln.get("severity") or "UNKNOWN").upper()
                title = vuln.get("Title") or vuln.get("title") or f"Vulnerability in {pkg_name}"
                description = vuln.get("Description") or vuln.get("description") or ""

                finding = {
                    "type": "SCA",
                    "pkg_name": str(pkg_name),
                    "installed_version": str(installed_ver),
                    "fixed_version": str(fixed_ver),
                    "vuln_id": str(vuln_id),
                    "severity": severity,
                    "file": rel_target or "dependencies",
                    "title": str(title).strip(),
                    "description": str(description).strip(),
                    "reachability": "PENDING_ANALYSIS",
                    "effective_severity": severity,
                    "remediation_needed": severity in {"CRITICAL", "HIGH"},
                }
                normalized.append(finding)

        return normalized
