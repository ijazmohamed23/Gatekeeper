"""GK-008: Server-Side Request Forgery (SSRF) Detection Rule (CWE-918)."""

import ast
from typing import Any, Dict, List
from models.finding import SecurityFinding
from rules.base_rule import BaseASTRule, get_call_chain


class RuleGK008(BaseASTRule):
    """Detects outbound HTTP requests using dynamic, non-constant URLs (potential SSRF)."""

    rule_id = "GK-008"
    cwe = "CWE-918"
    severity = "MEDIUM"
    message_template = "Potential Server-Side Request Forgery (SSRF): outbound HTTP request to dynamic URL."

    HTTP_REQUEST_FUNCS = {
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.patch",
        "requests.head",
        "requests.request",
        "httpx.get",
        "httpx.post",
        "httpx.put",
        "httpx.delete",
        "httpx.request",
        "urllib.request.urlopen",
        "urllib2.urlopen",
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

        if func_name in self.HTTP_REQUEST_FUNCS and node.args:
            url_arg = node.args[0]

            # Literal string URLs (e.g. requests.get("https://api.example.com")) are safe from SSRF
            if isinstance(url_arg, ast.Constant) and isinstance(url_arg.value, str):
                return findings

            # Dynamic URL: variable, f-string, concatenation, or expression
            findings.append(
                self.create_finding(
                    node=node,
                    file_path=file_path,
                    source_lines=source_lines,
                    custom_message=f"Potential SSRF (CWE-918): outbound HTTP call via '{func_name}()' uses a dynamic URL parameter. Requires Taint Analysis to verify untrusted source control.",
                    sink=func_name,
                    ast_confidence=0.75,
                    evidence=f"Call to {func_name} with dynamic URL argument",
                )
            )

        return findings
