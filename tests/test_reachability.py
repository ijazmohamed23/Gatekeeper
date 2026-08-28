"""Unit Tests for AST Call-Graph Reachability Engine."""

import ast
import tempfile
from pathlib import Path

from app.analysis.reachability import ASTCallGraphVisitor, ReachabilityEngine


def test_ast_visitor_import_and_call_resolution():
    sample_code = """
import requests as req
from yaml import load as yload, safe_load
import os.path as osp

def run_task():
    resp = req.get("https://api.example.com")
    config = yload("key: value")
    safe_config = safe_load("key: value")
    p = osp.join("dir", "file.txt")
    return resp, config, safe_config, p
"""
    tree = ast.parse(sample_code)
    visitor = ASTCallGraphVisitor(file_path="service.py")
    visitor.visit(tree)

    assert "requests" in visitor.imported_modules
    assert "yaml" in visitor.imported_modules
    assert "os.path" in visitor.imported_modules

    assert visitor.aliases.get("req") == "requests"
    assert visitor.aliases.get("yload") == "yaml.load"
    assert visitor.aliases.get("safe_load") == "yaml.safe_load"
    assert visitor.aliases.get("osp") == "os.path"

    # Verify resolved call invocations
    assert "requests.get" in visitor.invoked_calls
    assert "yaml.load" in visitor.invoked_calls
    assert "yaml.safe_load" in visitor.invoked_calls
    assert "os.path.join" in visitor.invoked_calls


def test_reachability_engine_reachability_classification():
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)

        # Create Python files in repository
        app_file = tmp_path / "app.py"
        app_file.write_text(
            """
import requests
import yaml

def parse_input(data):
    # Vulnerable yaml call
    return yaml.load(data)

def fetch_data():
    return requests.get("https://example.com")
""",
            encoding="utf-8",
        )

        utils_file = tmp_path / "utils.py"
        utils_file.write_text(
            """
from PIL import Image

def resize_img(path):
    img = Image.open(path)
    return img.resize((100, 100))
""",
            encoding="utf-8",
        )

        # Mock SCA findings from Trivy
        sca_vulnerabilities = [
            {
                "type": "SCA",
                "pkg_name": "pyyaml",
                "installed_version": "5.3.1",
                "fixed_version": "5.4",
                "vuln_id": "CVE-2020-14343",
                "severity": "CRITICAL",
                "file": "requirements.txt",
                "title": "PyYAML Arbitrary Code Execution",
            },
            {
                "type": "SCA",
                "pkg_name": "requests",
                "installed_version": "2.20.0",
                "fixed_version": "2.31.0",
                "vuln_id": "CVE-2023-32681",
                "severity": "HIGH",
                "file": "requirements.txt",
                "title": "Requests Proxy-Authorization Leak",
            },
            {
                "type": "SCA",
                "pkg_name": "pillow",
                "installed_version": "8.0.0",
                "fixed_version": "8.1.1",
                "vuln_id": "CVE-2021-25290",
                "severity": "HIGH",
                "file": "requirements.txt",
                "title": "Pillow Buffer Overflow",
            },
            {
                "type": "SCA",
                "pkg_name": "jinja2",
                "installed_version": "2.10.1",
                "fixed_version": "2.11.3",
                "vuln_id": "CVE-2020-28493",
                "severity": "CRITICAL",
                "file": "requirements.txt",
                "title": "Jinja2 ReDoS Vulnerability",
            },
            {
                "type": "SCA",
                "pkg_name": "urllib3",
                "installed_version": "1.24.1",
                "fixed_version": "1.26.5",
                "vuln_id": "CVE-2021-33503",
                "severity": "HIGH",
                "file": "requirements.txt",
                "title": "urllib3 Catastrophic Backtracking",
            },
        ]

        engine = ReachabilityEngine(repo_path=str(tmp_path))
        enriched = engine.analyze_reachability(sca_vulnerabilities)

        results_by_pkg = {item["pkg_name"]: item for item in enriched}

        # 1. pyyaml should be REACHABLE (imported & called via yaml.load)
        assert results_by_pkg["pyyaml"]["reachability"] == "REACHABLE"
        assert results_by_pkg["pyyaml"]["effective_severity"] == "CRITICAL"
        assert results_by_pkg["pyyaml"]["remediation_needed"] is True

        # 2. requests should be REACHABLE
        assert results_by_pkg["requests"]["reachability"] == "REACHABLE"
        assert results_by_pkg["requests"]["effective_severity"] == "HIGH"
        assert results_by_pkg["requests"]["remediation_needed"] is True

        # 3. pillow should be REACHABLE via PIL.Image
        assert results_by_pkg["pillow"]["reachability"] == "REACHABLE"
        assert results_by_pkg["pillow"]["effective_severity"] == "HIGH"
        assert results_by_pkg["pillow"]["remediation_needed"] is True

        # 4. jinja2 should be UNREACHABLE (not imported or called)
        assert results_by_pkg["jinja2"]["reachability"] == "UNREACHABLE"
        assert results_by_pkg["jinja2"]["effective_severity"] == "UNREACHABLE_LOW"
        assert results_by_pkg["jinja2"]["remediation_needed"] is False

        # 5. urllib3 should be UNREACHABLE
        assert results_by_pkg["urllib3"]["reachability"] == "UNREACHABLE"
        assert results_by_pkg["urllib3"]["effective_severity"] == "UNREACHABLE_LOW"
        assert results_by_pkg["urllib3"]["remediation_needed"] is False
