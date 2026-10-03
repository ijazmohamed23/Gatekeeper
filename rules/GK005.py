"""GK-005: Hardcoded Secrets Detection Rule (CWE-798)."""

import ast
import re
from typing import Any, Dict, List
from models.finding import SecurityFinding
from rules.base_rule import BaseASTRule

SECRET_VAR_PATTERN = re.compile(
    r"(?:api_?key|secret(?:_?key|_?token|_?val)?|auth_?token|access_?token|token|private_?key|password|passwd|pwd|jwt_?secret|db_?pass)",
    re.IGNORECASE,
)

IGNORED_VALUE_PATTERNS = re.compile(
    r"^(?:|none|null|false|true|dummy|test|default|changeme|change_me|example|placeholder|todo|<.*>|\$\{.*\})$",
    re.IGNORECASE,
)


class RuleGK005(BaseASTRule):
    """Detects obvious hardcoded secrets, credentials, and API keys assigned in source code AST."""

    rule_id = "GK-005"
    cwe = "CWE-798"
    severity = "HIGH"
    message_template = "Hardcoded secret or credential assignment detected in source code."

    def check(
        self,
        node: ast.AST,
        file_path: str,
        source_lines: List[str],
        context: Dict[str, Any],
    ) -> List[SecurityFinding]:
        findings: List[SecurityFinding] = []

        # Only inspect AST Assign nodes (never raw text/comments)
        if not isinstance(node, ast.Assign):
            return findings

        # Check assigned value is a string literal (ast.Constant)
        if not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
            return findings

        literal_val = node.value.value.strip()

        # Skip empty or obvious placeholder values
        if len(literal_val) < 6 or IGNORED_VALUE_PATTERNS.match(literal_val):
            return findings

        for target in node.targets:
            target_name = ""
            if isinstance(target, ast.Name):
                target_name = target.id
            elif isinstance(target, ast.Attribute):
                target_name = target.attr

            if target_name and SECRET_VAR_PATTERN.search(target_name):
                # Redact middle of secret in evidence
                redacted = (
                    f"{literal_val[:3]}...{literal_val[-3:]}"
                    if len(literal_val) > 8
                    else "***"
                )
                findings.append(
                    self.create_finding(
                        node=node,
                        file_path=file_path,
                        source_lines=source_lines,
                        custom_message=f"Hardcoded credential assigned to variable '{target_name}'. Use environment variables (e.g. os.getenv) instead.",
                        sink="hardcoded_secret",
                        ast_confidence=0.92,
                        evidence=f"{target_name} = '{redacted}'",
                    )
                )

        return findings
