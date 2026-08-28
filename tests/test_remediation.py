"""Unit Tests for Agentic AI Remediation Engine (Google Gemini 2.5)."""

import json
from unittest.mock import MagicMock, patch

from app.ai.remediation import GeminiRemediationAgent


def test_build_prompt_structure():
    agent = GeminiRemediationAgent()
    file_path = "db/database.py"
    file_content = "def get_user(uid):\n    return cursor.execute('SELECT * FROM users WHERE id = %s' % uid)\n"
    finding = {
        "type": "SAST",
        "check_id": "python.lang.security.audit.sqli.format-string-sqli",
        "severity": "HIGH",
        "line": 2,
        "description": "SQL Injection through formatted string parameter",
        "code_snippet": "cursor.execute('SELECT * FROM users WHERE id = %s' % uid)",
    }
    ast_ctx = {"rules": ["sqli-check"]}

    prompt = agent._build_prompt(file_path, file_content, finding, ast_ctx)

    assert "GateKeeper AI" in prompt
    assert "db/database.py" in prompt
    assert "python.lang.security.audit.sqli.format-string-sqli" in prompt
    assert "SQL Injection through formatted string parameter" in prompt
    assert "cursor.execute" in prompt
    assert "fixed_content" in prompt


def test_parse_json_response_clean():
    agent = GeminiRemediationAgent()
    finding = {"rule_id": "test-rule"}
    original_code = "SECRET = '12345'"

    raw_json = json.dumps(
        {
            "explanation": "Extracted secret to environment variable",
            "fixed_content": "import os\nSECRET = os.getenv('SECRET_KEY')",
        }
    )

    result = agent._parse_json_response(raw_json, original_code, finding)
    assert result["explanation"] == "Extracted secret to environment variable"
    assert "os.getenv('SECRET_KEY')" in result["fixed_content"]


def test_parse_json_response_with_markdown_fences():
    agent = GeminiRemediationAgent()
    finding = {"rule_id": "test-rule"}
    original_code = "SECRET = '12345'"

    raw_json_wrapped = """```json
{
    "explanation": "Fixed SQL injection vulnerability",
    "fixed_content": "cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))"
}
```"""

    result = agent._parse_json_response(raw_json_wrapped, original_code, finding)
    assert result["explanation"] == "Fixed SQL injection vulnerability"
    assert "(uid,)" in result["fixed_content"]


def test_gemini_client_live_mock():
    mock_client = MagicMock()
    mock_response = MagicMock()
    mock_response.text = json.dumps(
        {
            "explanation": "Autonomous Gemini 2.5 Flash refactor applied",
            "fixed_content": "import os\nAPI_KEY = os.getenv('API_KEY')",
        }
    )
    mock_client.models.generate_content.return_value = mock_response

    agent = GeminiRemediationAgent(api_key="valid-mock-key")
    agent._client = mock_client

    finding = {
        "type": "SECRET",
        "rule_id": "gitleaks.generic-api-key",
        "line": 1,
        "description": "Hardcoded API Key detected",
    }

    result = agent.generate_code_fix(
        file_path="config.py",
        file_content="API_KEY = 'supersecrettoken123'",
        finding=finding,
    )

    mock_client.models.generate_content.assert_called_once()
    assert result["explanation"] == "Autonomous Gemini 2.5 Flash refactor applied"
    assert "os.getenv('API_KEY')" in result["fixed_content"]


def test_heuristic_fallback_secret_remediation():
    agent = GeminiRemediationAgent(api_key=None)
    finding = {
        "type": "SECRET",
        "rule_id": "gitleaks.generic-api-key",
        "line": 1,
        "description": "Hardcoded secret",
    }
    original = 'API_TOKEN = "ghp_secret_token_12345"\n'
    result = agent._heuristic_fallback_remediation("auth.py", original, finding)

    assert "os.getenv" in result["fixed_content"]
    assert "import os" in result["fixed_content"]


def test_heuristic_fallback_yaml_remediation():
    agent = GeminiRemediationAgent(api_key=None)
    finding = {
        "type": "SAST",
        "rule_id": "semgrep.pyyaml.unsafe-load",
        "line": 2,
        "description": "Unsafe YAML deserialization",
    }
    original = "import yaml\nconfig = yaml.load(raw_data)\n"
    result = agent._heuristic_fallback_remediation("config.py", original, finding)

    assert "yaml.safe_load(raw_data)" in result["fixed_content"]
