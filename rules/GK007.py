"""GK-007: Path Traversal Detection Rule (CWE-22)."""

import ast
from typing import Any, Dict, List
from models.finding import SecurityFinding
from rules.base_rule import BaseASTRule, get_call_chain


class RuleGK007(BaseASTRule):
    """Detects unsafe file and directory operations with dynamically constructed file paths."""

    rule_id = "GK-007"
    cwe = "CWE-22"
    severity = "HIGH"
    message_template = "Potential Path Traversal: dynamic filesystem access without canonicalization."

    FILESYSTEM_SINKS = {
        "open",
        "io.open",
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.listdir",
        "shutil.rmtree",
        "shutil.copy",
        "shutil.move",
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

        if func_name in self.FILESYSTEM_SINKS and node.args:
            path_arg = node.args[0]

            is_dynamic = False
            reason = ""

            # Check for dynamic path concatenation: open("uploads/" + filename)
            if isinstance(path_arg, ast.BinOp) and isinstance(path_arg.op, ast.Add):
                is_dynamic = True
                reason = "Path constructed using string concatenation ('+')"

            # Check for f-string path interpolation: open(f"data/{user_path}")
            elif isinstance(path_arg, ast.JoinedStr):
                # Ensure it has expression parts, not just literal strings
                if any(isinstance(v, ast.FormattedValue) for v in path_arg.values):
                    is_dynamic = True
                    reason = "Path constructed using dynamic f-string formatting"

            # Check for format call: open("data/{}".format(filename))
            elif isinstance(path_arg, ast.Call):
                if isinstance(path_arg.func, ast.Attribute) and path_arg.func.attr == "format":
                    is_dynamic = True
                    reason = "Path constructed using str.format()"

            if is_dynamic:
                findings.append(
                    self.create_finding(
                        node=node,
                        file_path=file_path,
                        source_lines=source_lines,
                        custom_message=f"Potential Path Traversal (CWE-22): {reason} passed to '{func_name}()'. Validate against directory traversal (../) or use os.path.basename().",
                        sink=func_name,
                        ast_confidence=0.85,
                        evidence=f"Call to {func_name} with dynamic path expression",
                    )
                )

        return findings
