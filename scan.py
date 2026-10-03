"""Command-Line Interface (CLI) Security Scanner powered by GateKeeper AI Agents.

Usage:
    python scan.py <file_or_directory_path>
    python scan.py app.py
    python scan.py ../my-other-project
"""

import argparse
import os
import sys
from pathlib import Path

# Enable UTF-8 terminal encoding on Windows
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

from agents.ast_agent import ASTSecurityAgent


def main():
    parser = argparse.ArgumentParser(
        description="GateKeeper AI — Agentic DevSecOps Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  python scan.py app.py
  python scan.py ./routes/
  python scan.py "D:\\Project 7\\donation-management"
""",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default="demo",
        help="Path to Python file or repository directory to scan (default: run built-in demo)",
    )
    args = parser.parse_args()

    agent = ASTSecurityAgent()

    # Case 1: Built-in Demo check if no path provided
    if args.target == "demo":
        print("=" * 80)
        print("🛡️  GATEKEEPER AI — AGENTIC SECURITY SCANNER (DEMO MODE)")
        print("=" * 80)
        print("Tip: Scan any file or folder by running: python scan.py <path>\n")

        demo_code = '''import os
import pickle

API_KEY = "sk_live_1234567890abcdef1234567890"

def process(user_cmd, data):
    os.system(user_cmd)
    pickle.loads(data)
'''
        result = agent.run({"code": demo_code, "file": "sample_vulnerable.py"})
        target_name = "sample_vulnerable.py (In-Memory Demo)"
    else:
        target_path = Path(args.target).resolve()
        if not target_path.exists():
            print(f"❌ Error: Target path does not exist: {target_path}")
            sys.exit(1)

        print("=" * 80)
        print(f"🛡️  GATEKEEPER AI — SCANNING: {target_path}")
        print("=" * 80)

        if target_path.is_file():
            content = target_path.read_text(encoding="utf-8", errors="ignore")
            result = agent.run({"code": content, "file": target_path.name})
            target_name = target_path.name
        else:
            result = agent.run({"directory": str(target_path)})
            target_name = str(target_path)

    # Display Scan Results
    findings = result.get("findings", [])
    metadata = result.get("metadata", {})
    duration = metadata.get("duration_ms", 0)

    print(f"\nTarget:        {target_name}")
    print(f"Agent:         {result.get('agent')}")
    print(f"Scan Duration: {duration} ms")
    print(f"Status:        {result.get('status')}")
    print(f"Findings:      {len(findings)}")
    print("-" * 80)

    if not findings:
        print("✅ [GATE PASSED] No security flaws or policy violations detected!\n")
        sys.exit(0)

    critical_high = 0
    for i, f in enumerate(findings, 1):
        sev = f.get("severity", "MEDIUM")
        icon = "🚨" if sev in {"CRITICAL", "HIGH"} else "⚠️"
        if sev in {"CRITICAL", "HIGH"}:
            critical_high += 1

        print(f"{icon} Finding #{i}: [{sev}] {f.get('rule_id')} — {f.get('cwe')}")
        print(f"   Location:    {f.get('file')}:{f.get('line', 1)}")
        print(f"   Message:     {f.get('message')}")
        if f.get("sink"):
            print(f"   Sink API:    {f.get('sink')}")
        if f.get("code_snippet"):
            print(f"   Code:        {f.get('code_snippet')}")
        if f.get("evidence"):
            print(f"   Evidence:    {f.get('evidence')}")
        print()

    print("=" * 80)
    if critical_high > 0:
        print(f"❌ [GATE FAILED] {critical_high} CRITICAL/HIGH security vulnerabilities must be resolved.")
        print("=" * 80)
        sys.exit(1)
    else:
        print(f"⚠️  [GATE WARNING] {len(findings)} low/medium issues detected.")
        print("=" * 80)
        sys.exit(0)


if __name__ == "__main__":
    main()
