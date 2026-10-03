"""GK-001: SQL Injection Detection Rule (CWE-89)."""

import ast
import re
from typing import Any, Dict, List
from models.finding import SecurityFinding
from rules.base_rule import BaseASTRule, get_call_chain

SQL_KEYWORDS_PATTERN = re.compile(
    r"\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE|UNION\s+SELECT)\b",
    re.IGNORECASE,
)


def _contains_sql_keyword(s: str) -> bool:
    return bool(SQL_KEYWORDS_PATTERN.search(s))


def _is_dangerous_sql_node(node: ast.AST, context: Dict[str, Any]) -> tuple[bool, str]:
    """Check if an expression represents dynamically formatted or concatenated SQL."""
    # 1. Binary string concatenation: "SELECT ... " + user_id
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Add):
            left_str = _extract_constant_str(node.left)
            right_str = _extract_constant_str(node.right)
            if (left_str and _contains_sql_keyword(left_str)) or (right_str and _contains_sql_keyword(right_str)):
                return True, "Dynamic SQL string concatenation via '+' operator"
        elif isinstance(node.op, ast.Mod):
            left_str = _extract_constant_str(node.left)
            if left_str and _contains_sql_keyword(left_str):
                return True, "Unsafe SQL string formatting via '%' modulo operator"

    # 2. JoinedStr (f-string): f"SELECT * FROM users WHERE id={user_id}"
    elif isinstance(node, ast.JoinedStr):
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                if _contains_sql_keyword(part.value):
                    return True, "Dynamic SQL query constructed using f-string interpolation"

    # 3. Method call: "SELECT ... {}".format(...)
    elif isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            base_str = _extract_constant_str(node.func.value)
            if base_str and _contains_sql_keyword(base_str):
                return True, "Unsafe SQL string construction using str.format()"

    # 4. Check if variable references an earlier dangerous assignment
    elif isinstance(node, ast.Name):
        var_name = node.id
        dangerous_vars = context.get("dangerous_sql_vars", {})
        if var_name in dangerous_vars:
            return True, f"Variable '{var_name}' holding dangerous dynamic SQL passed to execution"

    return False, ""


def _extract_constant_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


class RuleGK001(BaseASTRule):
    """Detects SQL Injection caused by dynamic string formatting or concatenation."""

    rule_id = "GK-001"
    cwe = "CWE-89"
    severity = "CRITICAL"
    message_template = "Potential SQL Injection detected: dynamic query construction or unparameterized execution."

    def check(
        self,
        node: ast.AST,
        file_path: str,
        source_lines: List[str],
        context: Dict[str, Any],
    ) -> List[SecurityFinding]:
        findings: List[SecurityFinding] = []

        # Maintain dangerous SQL variable tracking in context
        dangerous_sql_vars = context.setdefault("dangerous_sql_vars", {})

        # Track assignments: query = "SELECT ... " + id
        if isinstance(node, ast.Assign):
            is_danger, reason = _is_dangerous_sql_node(node.value, context)
            if is_danger:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        dangerous_sql_vars[target.id] = (node, reason)
                findings.append(
                    self.create_finding(
                        node=node,
                        file_path=file_path,
                        source_lines=source_lines,
                        custom_message=f"Potential SQL Injection: {reason}",
                        sink="sql_construction",
                        ast_confidence=0.95,
                    )
                )

        # Detect dangerous database execution calls
        elif isinstance(node, ast.Call):
            func_name = get_call_chain(node.func)
            # Match cursor.execute, connection.execute, session.execute, db.engine.execute, etc.
            if any(func_name.endswith(suffix) for suffix in (".execute", ".executemany", "execute")):
                if node.args:
                    query_arg = node.args[0]
                    is_danger, reason = _is_dangerous_sql_node(query_arg, context)
                    if is_danger:
                        findings.append(
                            self.create_finding(
                                node=node,
                                file_path=file_path,
                                source_lines=source_lines,
                                custom_message=f"SQL Injection vulnerability: {reason} passed to {func_name}()",
                                sink=func_name,
                                ast_confidence=0.98,
                            )
                        )

        return findings
