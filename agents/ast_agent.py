"""AST Security Agent for GateKeeper AI.

Statically parses Python Abstract Syntax Trees (AST) using Python's built-in `ast` module.
Executes deterministic security rules (GK-001 through GK-008) to detect vulnerabilities
without ever executing untrusted user code.
"""

import ast
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from agents.base_agent import BaseAgent
from models.finding import SecurityFinding
from rules import DEFAULT_RULES, BaseASTRule

logger = logging.getLogger("gatekeeper.agents.ast")


class ASTSecurityAgent(BaseAgent):
    """
    Autonomous deterministic AST Security Analysis Agent.

    Parses Python source code into abstract syntax trees and evaluates rules
    against AST node hierarchies.
    """

    def __init__(self, rules: Optional[List[BaseASTRule]] = None):
        super().__init__(name="ASTSecurityAgent")
        self.rules: List[BaseASTRule] = rules if rules is not None else DEFAULT_RULES

    def process(self, input_data: Any) -> Dict[str, Any]:
        """
        Process Python source code and detect security vulnerabilities.

        Accepted input formats:
        - str: source code string or directory path
        - dict with "code" (str) and optional "file" (str)
        - dict with "files" (dict mapping relative path -> code string)
        - dict with "repo_path" or "directory" (str)
        """
        findings: List[Dict[str, Any]] = []
        evidence_list: List[str] = []
        files_analyzed = 0
        syntax_errors = 0

        # Case 1: Dict with direct 'code' string
        if isinstance(input_data, dict) and "code" in input_data:
            file_name = input_data.get("file", "snippet.py")
            code_str = input_data["code"]
            file_findings, file_evidence, ok = self.analyze_source(code_str, file_name)
            findings.extend([f.to_dict() for f in file_findings])
            evidence_list.extend(file_evidence)
            files_analyzed += 1
            if not ok:
                syntax_errors += 1

        # Case 2: Dict with multiple 'files' {file_path: code_str}
        elif isinstance(input_data, dict) and "files" in input_data:
            for file_path, code_str in input_data["files"].items():
                file_findings, file_evidence, ok = self.analyze_source(code_str, file_path)
                findings.extend([f.to_dict() for f in file_findings])
                evidence_list.extend(file_evidence)
                files_analyzed += 1
                if not ok:
                    syntax_errors += 1

        # Case 3: Directory path string or dict with 'repo_path'
        else:
            dir_path = ""
            if isinstance(input_data, str) and os.path.exists(input_data):
                dir_path = input_data
            elif isinstance(input_data, dict) and "repo_path" in input_data:
                dir_path = input_data["repo_path"]
            elif isinstance(input_data, dict) and "directory" in input_data:
                dir_path = input_data["directory"]
            elif isinstance(input_data, str):
                # String treated as raw source snippet
                file_findings, file_evidence, ok = self.analyze_source(input_data, "snippet.py")
                findings.extend([f.to_dict() for f in file_findings])
                evidence_list.extend(file_evidence)
                files_analyzed += 1
                if not ok:
                    syntax_errors += 1

            if dir_path and os.path.isdir(dir_path):
                repo_findings, repo_evidence, scanned_count, syn_count = self.analyze_directory(dir_path)
                findings.extend([f.to_dict() for f in repo_findings])
                evidence_list.extend(repo_evidence)
                files_analyzed += scanned_count
                syntax_errors += syn_count

        return {
            "status": "SUCCESS" if syntax_errors == 0 else "WARNING",
            "findings": findings,
            "evidence": evidence_list,
            "metadata": {
                "files_analyzed": files_analyzed,
                "syntax_errors": syntax_errors,
                "rules_evaluated": len(self.rules),
                "total_findings": len(findings),
            },
        }

    def analyze_source(
        self,
        source_code: str,
        file_path: str = "app.py",
    ) -> tuple[List[SecurityFinding], List[str], bool]:
        """
        Parse and walk AST for a single Python source code string.

        Returns: (findings, evidence_list, success_bool)
        """
        findings: List[SecurityFinding] = []
        evidence_list: List[str] = []
        source_lines = source_code.splitlines()

        try:
            tree = ast.parse(source_code, filename=file_path)
        except SyntaxError as exc:
            self.logger.warning("SyntaxError parsing %s: %s (line %s)", file_path, exc.msg, exc.lineno)
            evidence_list.append(f"SyntaxError in {file_path}: {exc.msg} at line {exc.lineno}")
            return findings, evidence_list, False

        # Context shared across rule checks for this file
        context: Dict[str, Any] = {
            "file_path": file_path,
            "source_lines": source_lines,
        }

        # Walk AST node hierarchy
        for node in ast.walk(tree):
            for rule in self.rules:
                try:
                    rule_findings = rule.check(
                        node=node,
                        file_path=file_path,
                        source_lines=source_lines,
                        context=context,
                    )
                    for rf in rule_findings:
                        findings.append(rf)
                        evidence_str = (
                            f"[{rf.rule_id}][{rf.severity}] {rf.file}:{rf.line} - "
                            f"{rf.message} (Evidence: {rf.evidence or rf.code_snippet})"
                        )
                        evidence_list.append(evidence_str)
                except Exception as rule_exc:
                    self.logger.error("Error running rule %s on %s: %s", rule.rule_id, file_path, rule_exc)

        return findings, evidence_list, True

    def analyze_directory(
        self,
        directory_path: str,
    ) -> tuple[List[SecurityFinding], List[str], int, int]:
        """Recursively scan all Python files in a directory."""
        all_findings: List[SecurityFinding] = []
        all_evidence: List[str] = []
        root_dir = Path(directory_path).resolve()
        ignore_dirs = {".git", ".venv", "venv", "env", "__pycache__", "node_modules", ".pytest_cache"}

        files_scanned = 0
        syntax_errs = 0

        for current_root, dirs, files in os.walk(root_dir):
            dirs[:] = [d for d in dirs if d not in ignore_dirs]
            for file in files:
                if file.endswith(".py"):
                    full_file = Path(current_root) / file
                    rel_file = str(full_file.relative_to(root_dir)).replace("\\", "/")
                    try:
                        content = full_file.read_text(encoding="utf-8", errors="ignore")
                        f_findings, f_evidence, ok = self.analyze_source(content, rel_file)
                        all_findings.extend(f_findings)
                        all_evidence.extend(f_evidence)
                        files_scanned += 1
                        if not ok:
                            syntax_errs += 1
                    except Exception as exc:
                        self.logger.error("Failed reading %s: %s", rel_file, exc)

        return all_findings, all_evidence, files_scanned, syntax_errs
