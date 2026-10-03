"""GK-006: Weak Cryptography Detection Rule (CWE-327)."""

import ast
from typing import Any, Dict, List
from models.finding import SecurityFinding
from rules.base_rule import BaseASTRule, get_call_chain


class RuleGK006(BaseASTRule):
    """Detects usage of broken or weak cryptographic algorithms (MD5, SHA1)."""

    rule_id = "GK-006"
    cwe = "CWE-327"
    severity = "MEDIUM"
    message_template = "Use of broken or weak cryptographic hash algorithm detected (MD5/SHA1)."

    WEAK_DIRECT_FUNCS = {
        "hashlib.md5": "MD5",
        "hashlib.sha1": "SHA1",
        "md5.new": "MD5",
        "sha.new": "SHA",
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

        # 1. Direct invocation e.g., hashlib.md5(...) or hashlib.sha1(...)
        if func_name in self.WEAK_DIRECT_FUNCS:
            algo = self.WEAK_DIRECT_FUNCS[func_name]
            findings.append(
                self.create_finding(
                    node=node,
                    file_path=file_path,
                    source_lines=source_lines,
                    custom_message=f"Cryptographic hash algorithm '{algo}' is collision-prone and cryptographically broken. Use SHA-256 or SHA-3 instead.",
                    sink=func_name,
                    ast_confidence=0.96,
                    evidence=f"Call to {func_name}(...)",
                )
            )

        # 2. Dynamic constructor: hashlib.new("md5") or hashlib.new("sha1")
        elif func_name in {"hashlib.new", "new"}:
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                algo_name = node.args[0].value.strip().lower()
                if algo_name in {"md5", "sha1", "md4", "des", "rc4"}:
                    findings.append(
                        self.create_finding(
                            node=node,
                            file_path=file_path,
                            source_lines=source_lines,
                            custom_message=f"Insecure algorithm '{algo_name.upper()}' requested via {func_name}. Use modern secure ciphers/hashes (e.g. SHA-256, AES-GCM).",
                            sink=func_name,
                            ast_confidence=0.95,
                            evidence=f"Call to {func_name}('{algo_name}')",
                        )
                    )

        return findings
