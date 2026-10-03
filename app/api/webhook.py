"""GitHub Webhook Ingestion Gateway."""

import hashlib
import hmac
import json
import logging
import os
from typing import Any, Dict

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, Request, Response, status
from pydantic import BaseModel

from app.config import settings
from app.core.celery_app import scan_pull_request_task

logger = logging.getLogger("gatekeeper.webhook")
router = APIRouter()

ALLOWED_ACTIONS = {"opened", "synchronize", "reopened"}


def verify_github_signature(raw_body: bytes, signature_header: str | None, secret: str) -> bool:
    """Verify HMAC-SHA256 signature from GitHub webhook header in constant time."""
    if not signature_header or not secret:
        return False

    clean_header = signature_header.strip()
    clean_secret = secret.strip()

    if not clean_header.startswith("sha256="):
        return False

    expected_signature = "sha256=" + hmac.new(
        key=clean_secret.encode("utf-8"),
        msg=raw_body,
        digestmod=hashlib.sha256,
    ).hexdigest()

    return hmac.compare_digest(expected_signature, clean_header)


class WebhookResponse(BaseModel):
    status: str
    message: str
    task_id: str | None = None


@router.post(
    "/webhook",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=WebhookResponse,
    summary="GitHub Webhook Ingestion Endpoint",
)
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_github_event: str | None = Header(None, alias="X-GitHub-Event"),
    x_hub_signature_256: str | None = Header(None, alias="X-Hub-Signature-256"),
) -> WebhookResponse:
    """Receive and validate GitHub webhook events and dispatch security scans."""
    raw_body = await request.body()

    # Direct header lookup to handle any reverse proxy capitalization quirks
    event_name = (
        x_github_event
        or request.headers.get("x-github-event")
        or request.headers.get("X-GitHub-Event")
        or "unknown"
    ).lower()

    signature = (
        x_hub_signature_256
        or request.headers.get("x-hub-signature-256")
        or request.headers.get("X-Hub-Signature-256")
        or ""
    ).strip()

    # Dynamic reload of .env
    try:
        from dotenv import load_dotenv
        load_dotenv(override=True)
    except Exception:
        pass

    configured_secret = (os.getenv("GITHUB_WEBHOOK_SECRET") or settings.GITHUB_WEBHOOK_SECRET or "").strip()

    logger.info(
        "Incoming Webhook: event='%s', body_size=%d bytes, signature_present=%s",
        event_name,
        len(raw_body),
        bool(signature),
    )

    # 1. Handle GitHub ping event (Always allow ping for instant webhook validation)
    if event_name == "ping":
        logger.info("Received GitHub ping event. Returning 202 Success.")
        return WebhookResponse(status="success", message="Pong! Webhook successfully configured")

    # 2. Verify HMAC-SHA256 Signature
    if signature:
        is_valid = verify_github_signature(raw_body, signature, configured_secret)
        if not is_valid and settings.GITHUB_WEBHOOK_SECRET:
            is_valid = verify_github_signature(raw_body, signature, settings.GITHUB_WEBHOOK_SECRET.strip())

        if not is_valid:
            logger.warning(
                "HMAC signature mismatch. Secret used for validation: '%s...'",
                configured_secret[:6] if configured_secret else "none",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid HMAC-SHA256 signature",
            )
    else:
        if configured_secret and configured_secret not in {"default_webhook_secret", ""}:
            logger.warning("Missing X-Hub-Signature-256 header in webhook request")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid HMAC-SHA256 signature",
            )

    # 3. Filter for pull_request events
    if event_name != "pull_request":
        logger.info("Ignored non-PR event: '%s'", event_name)
        return WebhookResponse(
            status="ignored",
            message=f"Event '{event_name}' is not handled",
        )

    # 4. Parse payload
    try:
        payload: Dict[str, Any] = json.loads(raw_body.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Malformed JSON payload: {exc}",
        ) from exc

    action = payload.get("action")
    if action not in ALLOWED_ACTIONS:
        logger.info("Ignored PR action '%s'", action)
        return WebhookResponse(
            status="ignored",
            message=f"Action '{action}' ignored. Allowed actions: {list(ALLOWED_ACTIONS)}",
        )

    # 5. Extract metadata
    try:
        repository = payload["repository"]
        pull_request = payload["pull_request"]

        repo_full_name = repository["full_name"]
        clone_url = repository.get("clone_url") or repository.get("git_url")
        pr_number = int(pull_request["number"])
        head_sha = pull_request["head"]["sha"]
        base_ref = pull_request["base"]["ref"]
        head_ref = pull_request["head"]["ref"]
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Missing required webhook payload field: {exc}",
        ) from exc

    logger.info(
        "Enqueueing scan for %s PR #%d (head: %s, base: %s, action: %s)",
        repo_full_name,
        pr_number,
        head_sha,
        base_ref,
        action,
    )

    # 6. Fast Redis check for Celery; instantaneous fallback to FastAPI background tasks if Redis is offline
    task_id = "local-bg-scan"
    celery_dispatched = False

    try:
        import redis
        r = redis.from_url(settings.REDIS_URL, socket_connect_timeout=0.3, socket_timeout=0.3)
        if r.ping():
            task = scan_pull_request_task.delay(
                repo_full_name=repo_full_name,
                clone_url=clone_url,
                pr_number=pr_number,
                head_sha=head_sha,
                base_ref=base_ref,
                head_ref=head_ref,
            )
            task_id = str(task.id)
            celery_dispatched = True
    except Exception as exc:
        logger.info("Redis is not running (%s). Running scan via FastAPI background tasks.", exc)

    if not celery_dispatched:
        from app.core.orchestrator import SecurityOrchestrator

        def _execute_local_scan():
            try:
                orchestrator = SecurityOrchestrator(
                    repo_full_name=repo_full_name,
                    clone_url=clone_url,
                    pr_number=pr_number,
                    head_sha=head_sha,
                    base_ref=base_ref,
                    head_ref=head_ref,
                )
                orchestrator.run_pipeline()
            except Exception as scan_err:
                logger.error("Local background scan failed: %s", scan_err, exc_info=True)

        background_tasks.add_task(_execute_local_scan)

    return WebhookResponse(
        status="enqueued",
        message=f"Security scan enqueued for {repo_full_name} PR #{pr_number}",
        task_id=task_id,
    )
