"""Base Rule Definition for GateKeeper AI AST Security Rules."""

import ast
from typing import Any, Dict, List, Optional
from models.finding import SecurityFinding


def get_call_chain(node: ast.AST | None) -> str:
    """Recursively resolve call chain symbol e.g., os.system or subprocess.call."""
    if node is None:
        return ""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = get_call_chain(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


class BaseASTRule:
    """Abstract base class for all AST-based security detection rules."""

    rule_id: str = "GK-000"
    cwe: str = "CWE-000"
    severity: str = "INFO"
    message_template: str = "Security finding detected"

    def __init__(self):
        pass

    def check(
        self,
        node: ast.AST,
        file_path: str,
        source_lines: List[str],
        context: Dict[str, Any],
    ) -> List[SecurityFinding]:
        """Inspect an AST node and return any discovered SecurityFindings."""
        raise NotImplementedError("Rules must implement check()")

    def create_finding(
        self,
        node: ast.AST,
        file_path: str,
        source_lines: List[str],
        custom_message: Optional[str] = None,
        source: Optional[str] = None,
        sink: Optional[str] = None,
        ast_confidence: float = 0.9,
        evidence: Optional[str] = None,
    ) -> SecurityFinding:
        """Helper to build a standardized SecurityFinding from an AST node."""
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        end_line = getattr(node, "end_lineno", line)

        snippet = ""
        if 0 < line <= len(source_lines):
            snippet = source_lines[line - 1].strip()

        finding_id = f"{self.rule_id}-{file_path.replace('/', '_').replace('.', '_')}-L{line}"

        return SecurityFinding(
            id=finding_id,
            rule_id=self.rule_id,
            cwe=self.cwe,
            severity=self.severity,
            file=file_path,
            line=line,
            column=col,
            end_line=end_line,
            message=custom_message or self.message_template,
            source=source,
            sink=sink,
            ast_confidence=ast_confidence,
            status="FLAGGED",
            evidence=evidence or snippet,
            code_snippet=snippet,
        )
