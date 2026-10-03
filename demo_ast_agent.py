"""Interactive CLI demonstration of GateKeeper AI's AST Security Agent."""

import json
import sys

# Configure stdout encoding on Windows
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

from agents.ast_agent import ASTSecurityAgent


def run_ast_demo():
    agent = ASTSecurityAgent()

    sample_vulnerable_code = '''import os
import subprocess
import pickle
import hashlib
import requests

# GK-005: Hardcoded Secret (CWE-798)
API_SECRET_KEY = "sk_live_abcdef1234567890abcdef"

def execute_user_action(user_cmd, user_file, target_url, raw_data):
    # GK-001: SQL Injection (CWE-89)
    query = "SELECT * FROM accounts WHERE id=" + user_cmd
    cursor.execute(query)

    # GK-002: Command Injection (CWE-78)
    os.system(user_cmd)
    subprocess.call(user_cmd, shell=True)

    # GK-003: Code Injection (CWE-94)
    eval(user_cmd)

    # GK-004: Unsafe Deserialization (CWE-502)
    pickle.loads(raw_data)

    # GK-006: Weak Cryptography (CWE-327)
    weak_hash = hashlib.md5(user_cmd.encode()).hexdigest()

    # GK-007: Path Traversal (CWE-22)
    with open("uploads/" + user_file, "r") as f:
        content = f.read()

    # GK-008: Potential SSRF (CWE-918)
    resp = requests.get(target_url)

    return resp
'''

    sample_safe_code = '''import os

def calculate_sum(a, b):
    """Clean arithmetic with no dangerous calls."""
    return a + b

def load_static_config():
    """Safe static file open and safe literal URL fetch."""
    with open("config.json", "r") as f:
        data = f.read()
    return data
'''

    print("=" * 80)
    print("🛡️  GATEKEEPER AI — AST SECURITY AGENT DEMONSTRATION")
    print("=" * 80)

    # 1. Run on Vulnerable Code
    print("\n[+] [1/2] Analyzing Vulnerable Source Code Sample (vulnerable_service.py)...")
    vuln_result = agent.run({"code": sample_vulnerable_code, "file": "vulnerable_service.py"})

    print(f"Status:        {vuln_result['status']}")
    print(f"Agent:         {vuln_result['agent']}")
    print(f"Execution:     {vuln_result['metadata']['duration_ms']} ms")
    print(f"Findings:      {len(vuln_result['findings'])}")
    print("-" * 80)

    for i, finding in enumerate(vuln_result["findings"], 1):
        sev_icon = "🚨" if finding["severity"] in {"CRITICAL", "HIGH"} else "⚠️"
        print(f"  {sev_icon} [{finding['rule_id']}] [{finding['severity']}] {finding['cwe']} (Line {finding['line']})")
        print(f"     Message:    {finding['message']}")
        print(f"     Sink:       {finding.get('sink') or 'N/A'}")
        print(f"     Confidence: {finding.get('ast_confidence')}")
        print(f"     Evidence:   {finding.get('evidence')}")
        print()

    # 2. Run on Safe Code
    print("=" * 80)
    print("[+] [2/2] Analyzing Safe Source Code Sample (safe_service.py)...")
    safe_result = agent.run({"code": sample_safe_code, "file": "safe_service.py"})

    print(f"Status:        {safe_result['status']}")
    print(f"Agent:         {safe_result['agent']}")
    print(f"Execution:     {safe_result['metadata']['duration_ms']} ms")
    print(f"Findings:      {len(safe_result['findings'])}")
    if not safe_result["findings"]:
        print("  ✅ Clean! No security vulnerabilities or policy violations detected.")
    print("=" * 80)


if __name__ == "__main__":
    run_ast_demo()
