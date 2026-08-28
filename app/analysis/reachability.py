"""AST Call-Graph Reachability Engine.

Analyzes Python abstract syntax trees across a repository to verify whether
vulnerable dependencies flagged by SCA are actively imported and invoked in code.
Prunes unreachable CVEs to UNREACHABLE_LOW severity to eliminate false alarms.
"""

import ast
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

logger = logging.getLogger("gatekeeper.analysis.reachability")

# Known mapping of PyPI / package manager distribution names to Python import names
COMMON_PACKAGE_MODULE_MAP: Dict[str, List[str]] = {
    "pyyaml": ["yaml"],
    "pillow": ["PIL", "pillow"],
    "beautifulsoup4": ["bs4", "beautifulsoup4"],
    "scikit-learn": ["sklearn"],
    "pydantic-settings": ["pydantic_settings"],
    "pydantic-core": ["pydantic_core"],
    "gitpython": ["git"],
    "google-genai": ["google.genai", "google", "genai"],
    "google-api-python-client": ["googleapiclient"],
    "pygithub": ["github", "PyGithub"],
    "psycopg2-binary": ["psycopg2"],
    "psycopg2": ["psycopg2"],
    "opencv-python": ["cv2"],
    "opencv-python-headless": ["cv2"],
    "cryptography": ["cryptography"],
    "pyjwt": ["jwt"],
    "jinja2": ["jinja2"],
    "werkzeug": ["werkzeug"],
    "flask": ["flask"],
    "django": ["django"],
    "fastapi": ["fastapi"],
    "requests": ["requests"],
    "urllib3": ["urllib3"],
    "httpx": ["httpx"],
    "celery": ["celery"],
    "redis": ["redis"],
    "sqlalchemy": ["sqlalchemy"],
    "alembic": ["alembic"],
    "torch": ["torch"],
    "numpy": ["numpy"],
    "pandas": ["pandas"],
    "aiohttp": ["aiohttp"],
    "uvicorn": ["uvicorn"],
}


def _get_attribute_chain(node: ast.AST | None) -> str | None:
    """Recursively extract attribute chain e.g., requests.get or os.path.join."""
    if node is None:
        return None
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_attribute_chain(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    if isinstance(node, ast.Call):
        return _get_attribute_chain(node.func)
    return None


class ASTCallGraphVisitor(ast.NodeVisitor):
    """
    AST Visitor to inspect Python source code for module imports, aliases,
    and invocation call graphs.
    """

    def __init__(self, file_path: str = ""):
        self.file_path = file_path
        # Map alias/local name -> root module or full imported path
        # e.g., "req" -> "requests"
        self.aliases: Dict[str, str] = {}
        # Map function/class local name -> full symbol path
        # e.g., "load" -> "yaml.load"
        self.imported_symbols: Dict[str, str] = {}
        # All imported root modules
        self.imported_modules: Set[str] = set()
        # All resolved invoked function/method calls
        self.invoked_calls: Set[str] = set()
        # Detailed call sites: (file, line, resolved_symbol, raw_symbol)
        self.call_sites: List[Dict[str, Any]] = []

    def visit_Import(self, node: ast.Import) -> None:
        """Handle: import requests, import yaml as yml."""
        for alias in node.names:
            module_name = alias.name
            root_mod = module_name.split(".")[0]
            self.imported_modules.add(root_mod)
            self.imported_modules.add(module_name)

            local_name = alias.asname or alias.name
            self.aliases[local_name] = module_name

        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        """Handle: from yaml import load, from requests.auth import HTTPBasicAuth as Auth."""
        module_name = node.module or ""
        root_mod = module_name.split(".")[0] if module_name else ""
        if root_mod:
            self.imported_modules.add(root_mod)
        if module_name:
            self.imported_modules.add(module_name)

        for alias in node.names:
            local_name = alias.asname or alias.name
            if module_name:
                full_symbol = f"{module_name}.{alias.name}"
            else:
                full_symbol = alias.name
            self.imported_symbols[local_name] = full_symbol
            # Also register in aliases
            self.aliases[local_name] = full_symbol

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        """Handle: requests.get(), req.post(), yaml.load(), load()."""
        chain = _get_attribute_chain(node.func)
        if chain:
            resolved = self._resolve_symbol(chain)
            self.invoked_calls.add(resolved)
            self.call_sites.append(
                {
                    "file": self.file_path,
                    "line": getattr(node, "lineno", 1),
                    "raw_symbol": chain,
                    "resolved_symbol": resolved,
                }
            )

        self.generic_visit(node)

    def _resolve_symbol(self, raw_symbol: str) -> str:
        """Resolve aliases and imported symbols into canonical module paths."""
        parts = raw_symbol.split(".")
        head = parts[0]

        # 1. Check if head is a direct symbol import (e.g. from yaml import load -> load())
        if head in self.imported_symbols:
            resolved_head = self.imported_symbols[head]
            if len(parts) > 1:
                return f"{resolved_head}.{'.'.join(parts[1:])}"
            return resolved_head

        # 2. Check if head is an aliased module (e.g. import requests as req -> req.get())
        if head in self.aliases:
            resolved_head = self.aliases[head]
            if len(parts) > 1:
                return f"{resolved_head}.{'.'.join(parts[1:])}"
            return resolved_head

        return raw_symbol


class ReachabilityEngine:
    """
    AST Reachability Engine for cross-referencing SCA dependency vulnerabilities
    against repository call-graph symbol tables.
    """

    IGNORE_DIRS = {
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        "env",
        ".env",
        "node_modules",
        ".pytest_cache",
        "tests",  # Scan production source paths primary, but include if requested
    }

    def __init__(self, repo_path: str):
        self.repo_path = Path(repo_path).resolve()
        self.call_graph_visitors: List[ASTCallGraphVisitor] = []
        self.global_imported_modules: Set[str] = set()
        self.global_invoked_calls: Set[str] = set()
        self.global_call_sites: List[Dict[str, Any]] = []
        self._build_call_graph()

    def _build_call_graph(self) -> None:
        """Walk repository and parse all Python files into AST visitors."""
        if not self.repo_path.exists():
            logger.warning("Repository path does not exist: %s", self.repo_path)
            return

        for root, dirs, files in os.walk(self.repo_path):
            # Prune ignored directories
            dirs[:] = [d for d in dirs if d not in self.IGNORE_DIRS]

            for file in files:
                if file.endswith(".py"):
                    full_file_path = Path(root) / file
                    rel_file_path = str(full_file_path.relative_to(self.repo_path)).replace("\\", "/")
                    try:
                        source_code = full_file_path.read_text(encoding="utf-8")
                        tree = ast.parse(source_code, filename=rel_file_path)
                        visitor = ASTCallGraphVisitor(file_path=rel_file_path)
                        visitor.visit(tree)

                        self.call_graph_visitors.append(visitor)
                        self.global_imported_modules.update(visitor.imported_modules)
                        self.global_invoked_calls.update(visitor.invoked_calls)
                        self.global_call_sites.extend(visitor.call_sites)
                    except SyntaxError as exc:
                        logger.warning("Syntax error parsing %s for AST reachability: %s", rel_file_path, exc)
                    except Exception as exc:
                        logger.warning("Failed to parse %s for AST reachability: %s", rel_file_path, exc)

        logger.info(
            "AST Call Graph built: %d files parsed, %d imported modules, %d invoked calls",
            len(self.call_graph_visitors),
            len(self.global_imported_modules),
            len(self.global_invoked_calls),
        )

    def get_candidate_module_names(self, pkg_name: str) -> List[str]:
        """Resolve a package manager name to potential Python import module names."""
        clean_pkg = pkg_name.strip().lower()
        candidates = [clean_pkg, clean_pkg.replace("-", "_"), clean_pkg.replace("_", "-")]

        if clean_pkg in COMMON_PACKAGE_MODULE_MAP:
            candidates.extend(COMMON_PACKAGE_MODULE_MAP[clean_pkg])

        # Remove duplicates while preserving order
        unique_candidates: List[str] = []
        for c in candidates:
            c_clean = c.strip().lower()
            if c_clean and c_clean not in unique_candidates:
                unique_candidates.append(c_clean)

        return unique_candidates

    def is_package_reachable(self, pkg_name: str) -> Tuple[bool, str, List[Dict[str, Any]]]:
        """
        Determine whether a package is invoked/reachable in the repository AST.

        Returns: (is_reachable, evidence_message, matching_call_sites)
        """
        candidate_modules = self.get_candidate_module_names(pkg_name)

        matching_sites: List[Dict[str, Any]] = []

        # 1. Check invoked calls
        for site in self.global_call_sites:
            resolved_sym = site["resolved_symbol"].lower()
            for mod in candidate_modules:
                if resolved_sym == mod or resolved_sym.startswith(f"{mod}."):
                    matching_sites.append(site)
                    break

        if matching_sites:
            evidence = (
                f"Package '{pkg_name}' is REACHABLE via {len(matching_sites)} call sites "
                f"(e.g., {matching_sites[0]['resolved_symbol']} at {matching_sites[0]['file']}:{matching_sites[0]['line']})"
            )
            return True, evidence, matching_sites

        # 2. Check direct imports if no explicit call site captured
        imported_matches = []
        for mod in candidate_modules:
            for imported in self.global_imported_modules:
                if imported.lower() == mod or imported.lower().startswith(f"{mod}."):
                    imported_matches.append(imported)

        if imported_matches:
            evidence = f"Package '{pkg_name}' is REACHABLE (imported as {', '.join(imported_matches)})"
            return True, evidence, []

        # 3. Unreachable
        evidence = f"Package '{pkg_name}' is UNREACHABLE (no AST imports or function invocations found in codebase)"
        return False, evidence, []

    def analyze_reachability(self, sca_vulnerabilities: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Enrich SCA vulnerabilities with AST Call-Graph Reachability status.

        - If REACHABLE: retains original severity, remediation_needed=True
        - If UNREACHABLE: downgraded to UNREACHABLE_LOW, remediation_needed=False
        """
        enriched_vulnerabilities: List[Dict[str, Any]] = []

        for vuln in sca_vulnerabilities:
            enriched = dict(vuln)
            pkg_name = vuln.get("pkg_name", "")
            raw_severity = str(vuln.get("severity", "UNKNOWN")).upper()

            is_reachable, evidence, matching_sites = self.is_package_reachable(pkg_name)

            if is_reachable:
                enriched["reachability"] = "REACHABLE"
                enriched["effective_severity"] = raw_severity
                # Remediation needed if it's HIGH or CRITICAL
                enriched["remediation_needed"] = raw_severity in {"CRITICAL", "HIGH"}
                enriched["reachability_evidence"] = evidence
                enriched["call_sites"] = matching_sites[:5]  # limit to first 5 for reporting
            else:
                enriched["reachability"] = "UNREACHABLE"
                enriched["effective_severity"] = "UNREACHABLE_LOW"
                enriched["remediation_needed"] = False
                enriched["reachability_evidence"] = evidence
                enriched["call_sites"] = []

            enriched_vulnerabilities.append(enriched)

        return enriched_vulnerabilities
