# 🛡️ GateKeeper AI

**Autonomous Agentic DevSecOps Security Gate Platform**

[![Python 3.11](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115.8-009688.svg)](https://fastapi.tiangolo.com)
[![Celery](https://img.shields.io/badge/Celery-5.4.0-37814A.svg)](https://docs.celeryq.dev/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED.svg)](https://www.docker.com/)
[![Gemini 2.5](https://img.shields.io/badge/Gemini%202.5-Flash-4285F4.svg)](https://ai.google.dev/)
[![Tests](https://img.shields.io/badge/Tests-20%2F20%20Passed-brightgreen.svg)](tests/)

**GateKeeper AI** intercepts GitHub Pull Requests in real time, executes multi-engine security scans (Gitleaks, Semgrep, Trivy) in isolated ephemeral sandboxes, eliminates false alarms using **AST Call-Graph Reachability Analysis**, and autonomously refactors vulnerable code using **Google Gemini 2.5 Flash** to submit verified, ready-to-merge Fix Pull Requests (`security/fix-*`).

---

## 🏛️ System Architecture & Data Flow

```text
[ GitHub Pull Request Webhook ]
│ (HMAC-SHA256 Signed Payload)
▼
┌──────────────────────────────┐
│  FastAPI Ingestion Gateway   │ ──► Enqueue Background Task ──► [ Redis Broker ]
└──────────────────────────────┘                                         │
▼
┌──────────────────────────────┐
│   Celery Sandbox Worker      │
│  (Ephemeral Docker Runner)   │
└──────────────┬───────────────┘
│
┌────────────────────────────────────────────────────┼────────────────────────────────────────────────────┐
▼                                                    ▼                                                    ▼
┌─────────────────────┐                              ┌─────────────────────┐                              ┌─────────────────────┐
│   Gitleaks Engine   │                              │   Semgrep Engine    │                              │     Trivy / SCA     │
│ (Entropy & Secrets) │                              │    (SAST Rules)     │                              │  (CycloneDX SBOM)   │
└──────────┬──────────┘                              └──────────┬──────────┘                              └──────────┬──────────┘
└────────────────────────────────────────────────────┼────────────────────────────────────────────────────┘
│ Raw Findings
▼
┌──────────────────────────────┐
│ AST Call-Graph Reachability  │
│ (Filter Unreachable CVEs to  │
│     UNREACHABLE_LOW)         │
└──────────────┬───────────────┘
│ Actionable Findings
▼
┌──────────────────────────────┐
│  Gemini 2.5 Remediation Core │
│ (Autonomous Code Refactor)   │
└──────────────┬───────────────┘
│
┌─────────────────────────────────────┴─────────────────────────────────────┐
▼                                                                           ▼
┌──────────────────────────┐                                                ┌──────────────────────────┐
│    GitHub Checks API     │                                                │ Automated Fix PR Creator │
│ (Block Merge on Failure  │                                                │  (Branch: security/fix-* │
│  & Post Diff Comments)   │                                                │  & Ready-to-Merge PR)    │
└──────────────────────────┘                                                └──────────────────────────┘
```

---

## 🚀 Key Features

1. **⚡ Fast Ingestion Gateway**: Constant-time HMAC-SHA256 signature verification (`X-Hub-Signature-256`) preventing timing attacks. Filters Pull Request actions (`opened`, `synchronize`, `reopened`) and delegates heavy security scans asynchronously to Celery via Redis.
2. **📦 Multi-Engine Security Sandboxes**:
   - **Gitleaks**: High-entropy secret scanning (AWS tokens, Stripe keys, GitHub PATs, private keys).
   - **Semgrep**: Static Application Security Testing (SAST) for OWASP Top 10 flaws (SQLi, Command Injection, Insecure Deserialization).
   - **Trivy**: Software Composition Analysis (SCA) dependency vulnerability scanning and CycloneDX Software Bill of Materials (SBOM) generation.
   - *Built-in Native Engines*: Includes standalone Python regex and AST fallback engines that run automatically even if external CLI binaries are not on the host PATH.
3. **🧠 AST Call-Graph Reachability Engine**:
   - Parses repository Python Abstract Syntax Trees (`ast.NodeVisitor`), resolving imports, module aliases (`import requests as req`), and attribute call chains (`yaml.load`, `requests.post`).
   - Automatically downgrades unimported/uninvoked third-party CVEs to `UNREACHABLE_LOW` with `remediation_needed=False`, eliminating alert fatigue.
4. **🤖 Autonomous Gemini 2.5 Flash Remediation**:
   - Powered by the official Google GenAI SDK (`google-genai`) with model `gemini-2.5-flash` and strict JSON schemas (`response_mime_type="application/json"`).
   - Autonomous code refactoring (parameterizing SQL queries, replacing hardcoded credentials with `os.getenv`, sanitizing input).
5. **🔒 GitHub Security Gate Integration**:
   - Updates GitHub Checks API with `in_progress`, `success`, or `failure`.
   - Posts line-by-line review annotations and rich Markdown findings tables directly on the Pull Request.
   - Automatically creates a new branch and submits a ready-to-merge Fix Pull Request (`security/fix-pr<id>-<timestamp>`).
6. **🧹 Guaranteed Ephemeral Cleanup**: Every scan is executed in an isolated directory (`/tmp/gatekeeper_sandboxes/<uuid>`) and cleaned up securely via `finally` blocks.

---

## 📁 Repository Layout

```text
gatekeeper-ai/
├── docker-compose.yml              # Redis, FastAPI Gateway, and Celery Worker services
├── Dockerfile                      # Multi-scanner container with Gitleaks, Trivy & Semgrep
├── requirements.txt                # Pinned Python dependencies
├── .env                            # Active environment configuration (git ignored)
├── .env.example                    # Template environment configuration
├── .gitignore                      # Git ignore rules for secrets, caches, and binaries
├── pytest.ini                      # Pytest runner configuration
├── README.md                       # Complete documentation & setup guide
├── test_full_demo.py               # Interactive capability demonstration script
├── test_send_webhook.py            # Local webhook payload simulation script
├── app/
│   ├── __init__.py
│   ├── config.py                   # Pydantic BaseSettings environment configuration
│   ├── main.py                     # FastAPI application entrypoint & /health route
│   ├── api/
│   │   ├── __init__.py
│   │   └── webhook.py              # HMAC-SHA256 signed GitHub Webhook Gateway
│   ├── core/
│   │   ├── __init__.py
│   │   ├── celery_app.py           # Celery application & task worker definition
│   │   └── orchestrator.py         # Master DevSecOps pipeline orchestrator
│   ├── scanners/
│   │   ├── __init__.py
│   │   ├── gitleaks_runner.py      # Secret scanner wrapper & native regex engine
│   │   ├── semgrep_runner.py       # Semgrep SAST runner & native AST engine
│   │   └── trivy_runner.py         # Trivy SCA & CycloneDX SBOM runner
│   ├── analysis/
│   │   ├── __init__.py
│   │   └── reachability.py         # AST Call-Graph Reachability Engine
│   ├── ai/
│   │   ├── __init__.py
│   │   └── remediation.py          # Google Gemini 2.5 Flash agentic code refactor
│   └── services/
│       ├── __init__.py
│       └── github_client.py        # PyGithub wrapper for Checks API & Auto-Fix PRs
└── tests/
    ├── __init__.py
    ├── test_webhook.py             # HMAC verification and route tests
    ├── test_reachability.py        # AST visitor & reachability classification tests
    ├── test_remediation.py         # Gemini 2.5 prompt & structured JSON response tests
    └── test_orchestrator.py        # End-to-end pipeline execution tests
```

---

## 🛠️ Step-by-Step Setup from Scratch

Follow these instructions to set up and run the entire platform on a new machine.

### Step 1: Create and Activate Virtual Environment

Open PowerShell or terminal in the project directory:

```powershell
cd "D:\Project 7"

# Create virtual environment
python -m venv .venv

# Activate virtual environment (Windows PowerShell):
.\.venv\Scripts\Activate.ps1

# Or on Linux / macOS:
# source .venv/bin/activate
```

---

### Step 2: Install Python Dependencies

```powershell
pip install -r requirements.txt
```

---

### Step 3: Configure Environment Variables (`.env`)

Create your `.env` file from `.env.example`:

```powershell
Copy-Item .env.example .env
```

Open `.env` and configure your credentials:

```env
# 1. Webhook secret you choose (e.g. generate via: python -c "import secrets; print(secrets.token_hex(24))")
GITHUB_WEBHOOK_SECRET=d8e434efbb91279e5f7aac8e452492259b3d8898e772afb1

# 2. GitHub Personal Access Token (classic with 'repo' scope from https://github.com/settings/tokens)
GITHUB_APP_TOKEN=ghp_your_github_personal_access_token_here

# 3. Google Gemini API Key from https://aistudio.google.com/app/apikey
GEMINI_API_KEY=AIzaSy_your_gemini_api_key_here

# 4. Redis Broker Connection String
REDIS_URL=redis://localhost:6379/0

# 5. Base storage directory for isolated scan checkouts
SANDBOX_BASE_DIR=D:\tmp\gatekeeper_sandboxes

# 6. AI Model
GEMINI_MODEL=gemini-2.5-flash
```

---

### Step 4: Start Redis Server

Choose **one** of the following methods to run Redis:

- **Option A (Native Windows Portable Zip - No Docker needed)**:
  1. Download `Redis-x64-5.0.14.1.zip` from [tporadowski/redis/releases](https://github.com/tporadowski/redis/releases).
  2. Extract and run:
     ```powershell
     & "C:\path\to\redis-server.exe"
     ```
- **Option B (Docker)**:
  ```powershell
  docker run -d --name redis -p 6379:6379 redis:7-alpine
  ```
- **Option C (Free Cloud Redis - Zero Local Install)**:
  Create a free database at [upstash.com](https://upstash.com) and set `REDIS_URL=rediss://default:...@...upstash.io:6379` in `.env`.

---

### Step 5: Start Cloudflare Tunnel (To receive GitHub Webhooks)

Download `cloudflared.exe` or use the included binary in the project root:

```powershell
.\cloudflared.exe tunnel --url http://localhost:8000
```

In the output, copy your unique public HTTPS URL (e.g., `https://example-name.trycloudflare.com`).

---

### Step 6: Connect Webhook to your GitHub Repository

1. In your browser, open your GitHub repo:  
   👉 `https://github.com/<your-username>/<your-repo>/settings/hooks`
2. Click **Add webhook** and fill in:
   - **Payload URL**: `https://example-name.trycloudflare.com/api/v1/webhook`
   - **Content type**: `application/json`
   - **Secret**: The exact string matching `GITHUB_WEBHOOK_SECRET` in your `.env`
   - **Which events would you like to trigger this webhook?**: Select **Let me select individual events** ➔ Check ✅ **Pull requests**.
   - Ensure **Active** is checked.
3. Click **Add webhook**. GitHub will send a test ping, which will be received with a green checkmark `✔`.

---

## 🚦 How to Run the Platform

Open **4 PowerShell terminals** (all in `D:\Project 7`):

### 🟢 Terminal 1: Redis Server
```powershell
& "C:\path\to\redis-server.exe"
```

### 🟢 Terminal 2: FastAPI Gateway
```powershell
& ".\.venv\Scripts\uvicorn.exe" app.main:app --host 0.0.0.0 --port 8000 --reload
```
- API Docs (Swagger UI): [http://localhost:8000/docs](http://localhost:8000/docs)
- Health Probe: [http://localhost:8000/health](http://localhost:8000/health)

### 🟢 Terminal 3: Celery Worker Engine
```powershell
& ".\.venv\Scripts\celery.exe" -A app.core.celery_app.celery worker --loglevel=info --pool=threads --concurrency=4
```

### 🟢 Terminal 4: Cloudflare Tunnel
```powershell
.\cloudflared.exe tunnel --url http://localhost:8000
```

---

### 🐳 Alternative: 1-Command Docker Compose Launch

If Docker is preferred, run the complete multi-scanner stack in a single command:

```powershell
docker compose up --build -d
```
To view logs:
```powershell
docker compose logs -f api celery_worker
```
To stop:
```powershell
docker compose down
```

---

## 🧪 Testing & Verification Guide

### 1. Run Automated Test Suite (Pytest)
Run all 20 unit and integration tests covering HMAC signature validation, AST visitor, reachability engine, and Gemini 2.5 Flash remediation:

```powershell
& ".\.venv\Scripts\pytest.exe" tests/ -v
```

Expected output:
```text
tests/test_orchestrator.py::test_gitleaks_parser_normalization PASSED    [  5%]
tests/test_orchestrator.py::test_semgrep_parser_normalization PASSED     [ 10%]
tests/test_orchestrator.py::test_trivy_parser_normalization PASSED       [ 15%]
tests/test_orchestrator.py::test_orchestrator_pipeline_execution PASSED  [ 20%]
tests/test_reachability.py::test_ast_visitor_import_and_call_resolution PASSED [ 25%]
tests/test_reachability.py::test_reachability_engine_reachability_classification PASSED [ 30%]
tests/test_remediation.py::test_build_prompt_structure PASSED            [ 35%]
tests/test_remediation.py::test_parse_json_response_clean PASSED         [ 40%]
tests/test_remediation.py::test_parse_json_response_with_markdown_fences PASSED [ 45%]
tests/test_remediation.py::test_gemini_client_live_mock PASSED           [ 50%]
tests/test_remediation.py::test_heuristic_fallback_secret_remediation PASSED [ 55%]
tests/test_remediation.py::test_heuristic_fallback_yaml_remediation PASSED [ 60%]
tests/test_webhook.py::test_verify_github_signature_helper PASSED        [ 65%]
tests/test_webhook.py::test_webhook_missing_signature PASSED             [ 70%]
tests/test_webhook.py::test_webhook_invalid_signature PASSED             [ 75%]
tests/test_webhook.py::test_webhook_ping_event PASSED                    [ 80%]
tests/test_webhook.py::test_webhook_ignored_event PASSED                 [ 85%]
tests/test_webhook.py::test_webhook_ignored_pr_action PASSED             [ 90%]
tests/test_webhook.py::test_webhook_valid_pull_request_opened PASSED     [ 95%]
tests/test_webhook.py::test_health_check_endpoint PASSED                 [100%]
============================= 20 passed in 5.30s ==============================
```

---

### 2. Run the Interactive Multi-Engine Demo Script
Test the Secret Scanner, SAST Engine, AST Reachability analysis, and Gemini 2.5 Flash refactor live in your console:

```powershell
& ".\.venv\Scripts\python.exe" test_full_demo.py
```

---

### 3. Simulate an Incoming GitHub Webhook
Send a signed HMAC-SHA256 mock Pull Request event to your local FastAPI server:

```powershell
& ".\.venv\Scripts\python.exe" test_send_webhook.py
```

Output:
```json
Status Code: 202
Response: {
  "status": "enqueued",
  "message": "Security scan enqueued for octocat/Hello-World PR #1",
  "task_id": "4b6f129a-9e12-4c28-98e3-29a393f9c6d1"
}
```

---

### 4. End-to-End Test with a Real GitHub Pull Request

1. On your GitHub repository, click **Add file** ➔ **Create new file**.
2. Name it `vulnerable_app.py` and paste:
   ```python
   import os
   import yaml

   # 1. Hardcoded Secret (Gitleaks will detect this!)
   AWS_SECRET_KEY = "AKIAIOSFODNN7EXAMPLE"

   # 2. Insecure Deserialization (Semgrep will detect this!)
   def load_donation_data(raw_data):
       return yaml.load(raw_data)
   ```
3. Commit to a new branch and click **Create pull request**.
4. **Watch GateKeeper AI in action**:
   - Celery executes sandboxed scans and AST reachability analysis.
   - GitHub Check Run is marked **Failure / Action Required**.
   - Line-by-line review comments with a findings table are posted on the PR.
   - **Gemini 2.5 Flash** refactors the code and opens a ready-to-merge Fix PR (`security/fix-*`)! 🚀

---

## 📖 API Documentation

### `POST /api/v1/webhook`
GitHub Webhook ingestion gateway.
- **Headers**:
  - `X-GitHub-Event`: `pull_request` | `ping`
  - `X-Hub-Signature-256`: `sha256=<hmac_sha256_hex_digest>`
- **Response**: `202 Accepted`

### `GET /health`
Liveness probe.
- **Response**: `200 OK`
```json
{
  "status": "healthy",
  "service": "gatekeeper-ai",
  "version": "1.0.0",
  "sandbox_base_dir": "D:\\tmp\\gatekeeper_sandboxes"
}
```

---

## ❓ FAQ & Troubleshooting

- **Q: Webhook returns HTTP 401 Unauthorized on GitHub?**  
  *A: Verify that the `Secret` in GitHub Webhook settings matches the `GITHUB_WEBHOOK_SECRET` in your `.env` file without leading/trailing spaces.*
- **Q: GitHub Check Run says "Bad credentials"?**  
  *A: Generate a fresh GitHub Personal Access Token (classic) with the `repo` scope checked at [github.com/settings/tokens](https://github.com/settings/tokens) and paste it into `GITHUB_APP_TOKEN` in `.env`.*
- **Q: Where do I get a Gemini API key?**  
  *A: Get a free key at [aistudio.google.com/app/apikey](https://aistudio.google.com/app/apikey) and paste it into `GEMINI_API_KEY` in `.env`.*

---

## 📄 License
GateKeeper AI is open-source software licensed under the MIT License.
