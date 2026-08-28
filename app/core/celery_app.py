"""Celery Application and Background Task Definitions."""

import logging
from celery import Celery

from app.config import settings

logger = logging.getLogger("gatekeeper.celery")

celery = Celery(
    "gatekeeper_tasks",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
)

celery.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    worker_prefetch_multiplier=1,
)


@celery.task(name="scan_pull_request_task", bind=True, max_retries=1)
def scan_pull_request_task(
    self,
    repo_full_name: str,
    clone_url: str,
    pr_number: int,
    head_sha: str,
    base_ref: str,
    head_ref: str,
):
    """Background task to run the complete GateKeeper AI security pipeline on a PR."""
    from app.core.orchestrator import SecurityOrchestrator

    logger.info("Starting security pipeline task for %s PR #%d (Task ID: %s)", repo_full_name, pr_number, self.request.id)
    try:
        orchestrator = SecurityOrchestrator(
            repo_full_name=repo_full_name,
            clone_url=clone_url,
            pr_number=pr_number,
            head_sha=head_sha,
            base_ref=base_ref,
            head_ref=head_ref,
        )
        result = orchestrator.run_pipeline()
        return result
    except Exception as exc:
        logger.error("Security pipeline failed for %s PR #%d: %s", repo_full_name, pr_number, exc, exc_info=True)
        raise
