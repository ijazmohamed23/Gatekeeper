"""Simulate a signed GitHub Webhook event sent to the GateKeeper AI Gateway."""

import hashlib
import hmac
import json
import sys
import httpx

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

from app.config import settings

# Pull the secret directly from your .env configuration
SECRET = settings.GITHUB_WEBHOOK_SECRET
URL = "http://localhost:8000/api/v1/webhook"

# Simulated GitHub Pull Request "opened" event payload
payload = {
    "action": "opened",
    "repository": {
        "full_name": "octocat/Hello-World",
        "clone_url": "https://github.com/octocat/Hello-World.git",
    },
    "pull_request": {
        "number": 1,
        "head": {
            "sha": "6dcb09b5b57875f334f61aebed695e2e4193db5e",
            "ref": "feature/security-test",
        },
        "base": {
            "ref": "main",
        },
    },
}

# Convert payload to bytes and compute HMAC-SHA256 signature
raw_bytes = json.dumps(payload).encode("utf-8")
signature = "sha256=" + hmac.new(SECRET.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()

headers = {
    "X-GitHub-Event": "pull_request",
    "X-Hub-Signature-256": signature,
    "Content-Type": "application/json",
}

print(f"📡 Sending signed webhook request to {URL}...")
try:
    response = httpx.post(URL, content=raw_bytes, headers=headers, timeout=10.0)
    print(f"✅ HTTP Status: {response.status_code}")
    print(f"📦 Response JSON:\n{json.dumps(response.json(), indent=2)}")
except httpx.ConnectError:
    print(f"❌ Connection Error: Could not reach {URL}.")
    print("👉 Make sure your FastAPI server is running in another terminal (uvicorn app.main:app --port 8000)")
except Exception as exc:
    print(f"❌ Error: {exc}")
