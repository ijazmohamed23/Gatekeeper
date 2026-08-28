"""Integration Tests for Security Pipeline Orchestrator and Scanner Parsers."""

import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from app.core.orchestrator import SecurityOrchestrator
from app.scanners.gitleaks_runner import GitleaksRunner
from app.scanners.semgrep_runner import SemgrepRunner
from app.scanners.trivy_runner import TrivyRunner


def test_gitleaks_parser_normalization():
    raw_gitleaks = [
        {
            "Description": "AWS Access Key",
            "StartLine": 14,
            "EndLine": 14,
            "Secret": "AKIAIOSFODNN7EXAMPLE",
            "File": "config/aws.py",
            "RuleID": "aws-access-key-id",
        }
    ]
    findings = GitleaksRunner.parse_findings(raw_gitleaks)
    assert len(findings) == 1
    f = findings[0]
    assert f["type"] == "SECRET"
    assert f["rule_id"] == "aws-access-key-id"
    assert f["file"] == "config/aws.py"
    assert f["line"] == 14
    assert f["severity"] == "CRITICAL"
    assert "AKIA" in f["secret_match"]


def test_semgrep_parser_normalization():
    raw_semgrep = {
        "results": [
            {
                "check_id": "python.lang.security.deserialization.pickle",
                "path": "app/loader.py",
                "start": {"line": 22},
                "end": {"line": 22},
                "extra": {
                    "message": "Avoid using pickle.load with untrusted data",
                    "severity": "ERROR",
                    "lines": "data = pickle.load(stream)",
                },
            }
        ]
    }
    findings = SemgrepRunner.parse_findings(raw_semgrep)
    assert len(findings) == 1
    f = findings[0]
    assert f["type"] == "SAST"
    assert f["check_id"] == "python.lang.security.deserialization.pickle"
    assert f["severity"] == "HIGH"
    assert f["line"] == 22
    assert "pickle" in f["code_snippet"]


def test_trivy_parser_normalization():
    raw_trivy = {
        "Results": [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2023-9999",
                        "PkgName": "cryptography",
                        "InstalledVersion": "3.2",
                        "FixedVersion": "3.3.2",
                        "Severity": "HIGH",
                        "Title": "Timing Attack in Cryptography",
                        "Description": "Bleichenbacher timing attack vulnerability",
                    }
                ],
            }
        ]
    }
    findings = TrivyRunner.parse_vulnerabilities(raw_trivy)
    assert len(findings) == 1
    f = findings[0]
    assert f["type"] == "SCA"
    assert f["pkg_name"] == "cryptography"
    assert f["vuln_id"] == "CVE-2023-9999"
    assert f["severity"] == "HIGH"
    assert f["fixed_version"] == "3.3.2"


@patch("app.core.orchestrator.git.Repo.clone_from")
def test_orchestrator_pipeline_execution(mock_clone):
    with tempfile.TemporaryDirectory() as sandbox_root:
        orchestrator = SecurityOrchestrator(
            repo_full_name="acme/test-app",
            clone_url="https://github.com/acme/test-app.git",
            pr_number=55,
            head_sha="0123456789abcdef",
            base_ref="main",
            head_ref="security/patch-1",
            sandbox_base_dir=sandbox_root,
        )

        # Mock Git clone by creating local files directly in sandbox
        def fake_clone(url, target_path, no_checkout=False):
            p = Path(target_path)
            p.mkdir(parents=True, exist_ok=True)
            (p / "main.py").write_text(
                "import os\nAPI_KEY = 'hardcoded_secret_token_12345'\n",
                encoding="utf-8",
            )
            mock_repo = MagicMock()
            return mock_repo

        mock_clone.side_effect = fake_clone

        # Mock Scanners to return a Secret finding
        with patch.object(
            GitleaksRunner,
            "scan",
            return_value=[
                {
                    "type": "SECRET",
                    "rule_id": "generic-api-key",
                    "description": "Hardcoded secret detected",
                    "file": "main.py",
                    "line": 2,
                    "end_line": 2,
                    "secret_match": "har...345",
                    "raw_secret": "hardcoded_secret_token_12345",
                    "severity": "CRITICAL",
                }
            ],
        ), patch.object(SemgrepRunner, "scan", return_value=[]), patch.object(
            TrivyRunner,
            "scan",
            return_value={"vulnerabilities": [], "sbom": {}},
        ):

            result = orchestrator.run_pipeline()

            assert result["status"] == "completed"
            assert result["conclusion"] == "failure"
            assert result["actionable_findings"] == 1
            assert len(result["fix_prs_created"]) > 0
            # Ephemeral sandbox must be cleaned up
            assert not orchestrator.sandbox_path.exists()
