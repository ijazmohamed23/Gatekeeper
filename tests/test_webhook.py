"""Unit and Integration Tests for GitHub Webhook Gateway."""

import hashlib
import hmac
import json
from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient

from app.api.webhook import verify_github_signature
from app.config import settings
from app.main import app

client = TestClient(app)

SECRET = "test_webhook_secret_key_123"


def compute_signature(payload_bytes: bytes, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()


@pytest.fixture(autouse=True)
def override_settings(monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_WEBHOOK_SECRET", SECRET)


def test_verify_github_signature_helper():
    payload = b'{"hello": "world"}'
    valid_sig = compute_signature(payload, SECRET)
    assert verify_github_signature(payload, valid_sig, SECRET) is True
    assert verify_github_signature(payload, "sha256=invalidhash", SECRET) is False
    assert verify_github_signature(payload, "", SECRET) is False
    assert verify_github_signature(payload, None, SECRET) is False
    assert verify_github_signature(payload, valid_sig, "wrong_secret") is False


def test_webhook_missing_signature():
    response = client.post(
        "/api/v1/webhook",
        json={"action": "opened"},
        headers={"X-GitHub-Event": "pull_request"},
    )
    assert response.status_code == 401
    assert "Invalid HMAC-SHA256 signature" in response.json()["detail"]


def test_webhook_invalid_signature():
    payload = json.dumps({"action": "opened"}).encode("utf-8")
    response = client.post(
        "/api/v1/webhook",
        content=payload,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": "sha256=badf00d123456789",
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 401


def test_webhook_ping_event():
    payload = json.dumps({"zen": "Keep it logically awesome."}).encode("utf-8")
    sig = compute_signature(payload)
    response = client.post(
        "/api/v1/webhook",
        content=payload,
        headers={
            "X-GitHub-Event": "ping",
            "X-Hub-Signature-256": sig,
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 202
    assert response.json()["status"] == "success"
    assert "Pong" in response.json()["message"]


def test_webhook_ignored_event():
    payload = json.dumps({"action": "created"}).encode("utf-8")
    sig = compute_signature(payload)
    response = client.post(
        "/api/v1/webhook",
        content=payload,
        headers={
            "X-GitHub-Event": "issues",
            "X-Hub-Signature-256": sig,
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 202
    assert response.json()["status"] == "ignored"


def test_webhook_ignored_pr_action():
    payload_data = {
        "action": "closed",
        "repository": {"full_name": "org/repo"},
        "pull_request": {"number": 42},
    }
    payload = json.dumps(payload_data).encode("utf-8")
    sig = compute_signature(payload)
    response = client.post(
        "/api/v1/webhook",
        content=payload,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": sig,
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 202
    assert response.json()["status"] == "ignored"


@patch("app.api.webhook.scan_pull_request_task.delay")
def test_webhook_valid_pull_request_opened(mock_delay):
    mock_task = MagicMock()
    mock_task.id = "mock-task-uuid-1234"
    mock_delay.return_value = mock_task

    payload_data = {
        "action": "opened",
        "repository": {
            "full_name": "acme/secure-api",
            "clone_url": "https://github.com/acme/secure-api.git",
        },
        "pull_request": {
            "number": 101,
            "head": {"sha": "abc1234567890", "ref": "feature/payment-v2"},
            "base": {"ref": "main"},
        },
    }
    payload = json.dumps(payload_data).encode("utf-8")
    sig = compute_signature(payload)

    response = client.post(
        "/api/v1/webhook",
        content=payload,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": sig,
            "Content-Type": "application/json",
        },
    )

    assert response.status_code == 202
    res_json = response.json()
    assert res_json["status"] == "enqueued"
    assert res_json["task_id"] == "mock-task-uuid-1234"

    mock_delay.assert_called_once_with(
        repo_full_name="acme/secure-api",
        clone_url="https://github.com/acme/secure-api.git",
        pr_number=101,
        head_sha="abc1234567890",
        base_ref="main",
        head_ref="feature/payment-v2",
    )


def test_health_check_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
