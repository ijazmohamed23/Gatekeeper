"""GK-004: Unsafe Deserialization Detection Rule (CWE-502)."""

import ast
from typing import Any, Dict, List
from models.finding import SecurityFinding
from rules.base_rule import BaseASTRule, get_call_chain


class RuleGK004(BaseASTRule):
    """Detects dangerous deserialization patterns, specifically pickle.load / pickle.loads."""

    rule_id = "GK-004"
    cwe = "CWE-502"
    severity = "HIGH"
    message_template = "Insecure deserialization detected: pickle module can execute arbitrary code during deserialization."

    PICKLE_FUNCS = {
        "pickle.loads",
        "pickle.load",
        "_pickle.loads",
        "_pickle.load",
        "cPickle.loads",
        "cPickle.load",
    }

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

        if func_name in self.PICKLE_FUNCS:
            findings.append(
                self.create_finding(
                    node=node,
                    file_path=file_path,
                    source_lines=source_lines,
                    custom_message=f"Insecure deserialization via '{func_name}()'. Deserializing untrusted data with pickle leads to Remote Code Execution (RCE).",
                    sink=func_name,
                    ast_confidence=0.98,
                    evidence=f"Call to {func_name}(...)",
                )
            )

        return findings
