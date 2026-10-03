"""GK-003: Code Injection Detection Rule (CWE-94)."""

import ast
from typing import Any, Dict, List
from models.finding import SecurityFinding
from rules.base_rule import BaseASTRule, get_call_chain


class RuleGK003(BaseASTRule):
    """Detects dangerous dynamic code evaluation functions (eval, exec)."""

    rule_id = "GK-003"
    cwe = "CWE-94"
    severity = "CRITICAL"
    message_template = "Dangerous dynamic code execution function detected (eval/exec)."

    DANGEROUS_CALLS = {"eval", "exec", "builtins.eval", "builtins.exec"}

    def check(
        self,
        node: ast.AST,
        file_path: str,
        source_lines: List[str],
        context: Dict[str, Any],
    ) -> List[SecurityFinding]:
        findings: List[SecurityFinding] = []

        if not isinstance(node, ast.Call):
            return findings

        func_name = get_call_chain(node.func)

        if func_name in self.DANGEROUS_CALLS:
            arg_desc = "expression" if func_name.endswith("eval") else "code object/string"
            findings.append(
                self.create_finding(
                    node=node,
                    file_path=file_path,
                    source_lines=source_lines,
                    custom_message=f"Dangerous dynamic code evaluation via '{func_name}()' allowing arbitrary Python code execution.",
                    sink=func_name,
                    ast_confidence=0.99,
                    evidence=f"Call to {func_name}(...)",
                )
            )

        return findings
