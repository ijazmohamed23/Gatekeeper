"""GK-002: Command Injection Detection Rule (CWE-78)."""

import ast
from typing import Any, Dict, List
from models.finding import SecurityFinding
from rules.base_rule import BaseASTRule, get_call_chain


class RuleGK002(BaseASTRule):
    """Detects dangerous system command execution APIs susceptible to command injection."""

    rule_id = "GK-002"
    cwe = "CWE-78"
    severity = "CRITICAL"
    message_template = "Potential Command Injection detected: invocation of dangerous shell execution API."

    DANGEROUS_OS_FUNCS = {"os.system", "os.popen", "posix.system"}
    SUBPROCESS_FUNCS = {
        "subprocess.call",
        "subprocess.Popen",
        "subprocess.run",
        "subprocess.check_output",
        "subprocess.check_call",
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

        # 1. os.system(cmd) or os.popen(cmd)
        if func_name in self.DANGEROUS_OS_FUNCS:
            findings.append(
                self.create_finding(
                    node=node,
                    file_path=file_path,
                    source_lines=source_lines,
                    custom_message=f"Dangerous command execution API '{func_name}' invoked.",
                    sink=func_name,
                    ast_confidence=0.95,
                    evidence=f"Call to {func_name} with command argument",
                )
            )

        # 2. subprocess.*(..., shell=True)
        elif func_name in self.SUBPROCESS_FUNCS:
            has_shell_true = False
            for kw in node.keywords:
                if kw.arg == "shell":
                    # Check if constant True or truthy int
                    if isinstance(kw.value, ast.Constant) and bool(kw.value.value):
                        has_shell_true = True

            if has_shell_true:
                findings.append(
                    self.create_finding(
                        node=node,
                        file_path=file_path,
                        source_lines=source_lines,
                        custom_message=f"Subprocess API '{func_name}' executed with shell=True, enabling command injection.",
                        sink=func_name,
                        ast_confidence=0.98,
                        evidence=f"Call to {func_name}(..., shell=True)",
                    )
                )

        return findings
