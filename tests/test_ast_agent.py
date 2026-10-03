"""Unit Tests for AST Security Agent and GK-001 through GK-008 Rules."""

import pytest
from agents.ast_agent import ASTSecurityAgent
from models.finding import SecurityFinding


@pytest.fixture
def ast_agent():
    return ASTSecurityAgent()


def test_safe_code_no_critical_findings(ast_agent):
    safe_code = """
def add(a, b):
    return a + b

def multiply(x, y):
    result = x * y
    return result

def greet(name):
    msg = f"Hello, {name}!"
    print(msg)
"""
    result = ast_agent.run({"code": safe_code, "file": "safe_math.py"})
    assert result["status"] == "SUCCESS"
    assert result["agent"] == "ASTSecurityAgent"
    critical_or_high = [
        f for f in result["findings"] if f["severity"] in {"CRITICAL", "HIGH"}
    ]
    assert len(critical_or_high) == 0


def test_gk001_sql_injection_concatenation(ast_agent):
    vuln_code = """
def get_user(user_id):
    query = "SELECT * FROM users WHERE id=" + user_id
    cursor.execute(query)
"""
    result = ast_agent.run({"code": vuln_code, "file": "db.py"})
    findings = result["findings"]
    sqli_findings = [f for f in findings if f["rule_id"] == "GK-001"]
    assert len(sqli_findings) >= 1
    assert any(f["cwe"] == "CWE-89" for f in sqli_findings)
    assert any(f["severity"] == "CRITICAL" for f in sqli_findings)


def test_gk001_sql_injection_fstring(ast_agent):
    vuln_code = """
def find_item(item_name):
    cursor.execute(f"SELECT * FROM items WHERE name = '{item_name}'")
"""
    result = ast_agent.run({"code": vuln_code, "file": "items.py"})
    findings = result["findings"]
    sqli = [f for f in findings if f["rule_id"] == "GK-001"]
    assert len(sqli) >= 1
    assert sqli[0]["sink"] == "cursor.execute"


def test_gk002_command_injection_os_system(ast_agent):
    vuln_code = """
import os

def ping(host):
    os.system("ping -c 1 " + host)
"""
    result = ast_agent.run({"code": vuln_code, "file": "network.py"})
    cmd_findings = [f for f in result["findings"] if f["rule_id"] == "GK-002"]
    assert len(cmd_findings) >= 1
    assert cmd_findings[0]["cwe"] == "CWE-78"
    assert cmd_findings[0]["severity"] == "CRITICAL"
    assert cmd_findings[0]["sink"] == "os.system"


def test_gk002_command_injection_subprocess_shell_true(ast_agent):
    vuln_code = """
import subprocess

def run_script(cmd):
    subprocess.call(cmd, shell=True)
    subprocess.Popen(cmd, shell=True)
"""
    result = ast_agent.run({"code": vuln_code, "file": "runner.py"})
    cmd_findings = [f for f in result["findings"] if f["rule_id"] == "GK-002"]
    assert len(cmd_findings) == 2
    for f in cmd_findings:
        assert f["severity"] == "CRITICAL"


def test_gk002_safe_subprocess_shell_false(ast_agent):
    safe_code = """
import subprocess

def list_files():
    subprocess.run(["ls", "-la"], shell=False)
"""
    result = ast_agent.run({"code": safe_code, "file": "safe_subp.py"})
    cmd_findings = [f for f in result["findings"] if f["rule_id"] == "GK-002"]
    assert len(cmd_findings) == 0


def test_gk003_code_injection_eval_exec(ast_agent):
    vuln_code = """
def dynamic_calculate(expr):
    return eval(expr)

def run_arbitrary(code_str):
    exec(code_str)
"""
    result = ast_agent.run({"code": vuln_code, "file": "calc.py"})
    eval_findings = [f for f in result["findings"] if f["rule_id"] == "GK-003"]
    assert len(eval_findings) == 2
    assert all(f["cwe"] == "CWE-94" for f in eval_findings)
    assert all(f["severity"] == "CRITICAL" for f in eval_findings)


def test_gk004_unsafe_deserialization_pickle(ast_agent):
    vuln_code = """
import pickle

def load_payload(raw_bytes):
    return pickle.loads(raw_bytes)

def load_from_file(fp):
    return pickle.load(fp)
"""
    result = ast_agent.run({"code": vuln_code, "file": "serializer.py"})
    pickle_findings = [f for f in result["findings"] if f["rule_id"] == "GK-004"]
    assert len(pickle_findings) == 2
    assert all(f["cwe"] == "CWE-502" for f in pickle_findings)
    assert all(f["severity"] == "HIGH" for f in pickle_findings)


def test_gk005_hardcoded_secret(ast_agent):
    vuln_code = """
api_key = "ak_live_abcdef1234567890abcdef"
secret_token = "ghp_123456789012345678901234567890"
password = "SuperSecretPassword123!"
"""
    result = ast_agent.run({"code": vuln_code, "file": "config.py"})
    secret_findings = [f for f in result["findings"] if f["rule_id"] == "GK-005"]
    assert len(secret_findings) >= 3
    assert all(f["cwe"] == "CWE-798" for f in secret_findings)
    # Check that secrets in evidence are redacted
    assert not any("abcdef1234567890abcdef" in f["evidence"] for f in secret_findings)


def test_gk005_safe_secret_placeholder_and_env(ast_agent):
    safe_code = """
import os

api_key = os.getenv("API_KEY", "")
password = "placeholder"
dummy_secret = "test"
"""
    result = ast_agent.run({"code": safe_code, "file": "safe_config.py"})
    secret_findings = [f for f in result["findings"] if f["rule_id"] == "GK-005"]
    assert len(secret_findings) == 0


def test_gk006_weak_crypto_md5_sha1(ast_agent):
    vuln_code = """
import hashlib

def hash_pw(pw):
    h1 = hashlib.md5(pw.encode()).hexdigest()
    h2 = hashlib.sha1(pw.encode()).hexdigest()
    h3 = hashlib.new("md5")
    return h1, h2, h3
"""
    result = ast_agent.run({"code": vuln_code, "file": "crypto_util.py"})
    crypto_findings = [f for f in result["findings"] if f["rule_id"] == "GK-006"]
    assert len(crypto_findings) == 3
    assert all(f["cwe"] == "CWE-327" for f in crypto_findings)
    assert all(f["severity"] == "MEDIUM" for f in crypto_findings)


def test_gk007_path_traversal(ast_agent):
    vuln_code = """
def read_doc(user_file):
    with open("uploads/" + user_file, "r") as f:
        return f.read()

def read_dynamic(folder, name):
    return open(f"docs/{folder}/{name}").read()
"""
    result = ast_agent.run({"code": vuln_code, "file": "files.py"})
    path_findings = [f for f in result["findings"] if f["rule_id"] == "GK-007"]
    assert len(path_findings) == 2
    assert all(f["cwe"] == "CWE-22" for f in path_findings)
    assert all(f["severity"] == "HIGH" for f in path_findings)


def test_gk007_safe_constant_file_open(ast_agent):
    safe_code = """
def load_app_config():
    with open("config.json", "r") as f:
        return f.read()
"""
    result = ast_agent.run({"code": safe_code, "file": "safe_file.py"})
    path_findings = [f for f in result["findings"] if f["rule_id"] == "GK-007"]
    assert len(path_findings) == 0


def test_gk008_ssrf_dynamic_url(ast_agent):
    vuln_code = """
import requests

def fetch_webhook(target_url):
    return requests.get(target_url)

def post_data(endpoint):
    return requests.post(f"https://internal-service/{endpoint}")
"""
    result = ast_agent.run({"code": vuln_code, "file": "webhook.py"})
    ssrf_findings = [f for f in result["findings"] if f["rule_id"] == "GK-008"]
    assert len(ssrf_findings) == 2
    assert all(f["cwe"] == "CWE-918" for f in ssrf_findings)
    assert all(f["severity"] == "MEDIUM" for f in ssrf_findings)


def test_gk008_safe_constant_url(ast_agent):
    safe_code = """
import requests

def check_health():
    return requests.get("https://api.github.com/zen")
"""
    result = ast_agent.run({"code": safe_code, "file": "safe_request.py"})
    ssrf_findings = [f for f in result["findings"] if f["rule_id"] == "GK-008"]
    assert len(ssrf_findings) == 0


def test_ast_agent_syntax_error_graceful_handling(ast_agent):
    invalid_syntax = "def broken_code(a, b: return a +"
    result = ast_agent.run({"code": invalid_syntax, "file": "broken.py"})
    assert result["status"] == "WARNING"
    assert result["metadata"]["syntax_errors"] == 1
    assert len(result["evidence"]) >= 1
    assert "SyntaxError" in result["evidence"][0]


def test_finding_model_serialization():
    finding = SecurityFinding(
        id="F001",
        rule_id="GK-002",
        cwe="CWE-78",
        severity="CRITICAL",
        file="app.py",
        line=12,
        column=5,
        message="Possible command injection",
        source="request.args.get",
        sink="os.system",
        taint_path=["request.args.get", "cmd", "os.system"],
        ast_confidence=0.95,
        taint_confidence=1.0,
        ml_score=0.91,
        semantic_score=0.86,
        risk_score=0.94,
        status="FLAGGED",
    )
    d = finding.to_dict()
    assert d["id"] == "F001"
    assert d["cwe"] == "CWE-78"
    assert d["severity"] == "CRITICAL"
    assert d["taint_path"] == ["request.args.get", "cmd", "os.system"]
