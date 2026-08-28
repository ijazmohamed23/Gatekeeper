"""Application Configuration Module."""

import os
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """GateKeeper AI Configuration Settings."""

    # GitHub Webhook Security
    GITHUB_WEBHOOK_SECRET: str = "default_webhook_secret"

    # GitHub API Authentication Token
    GITHUB_APP_TOKEN: str = "default_github_token"

    # Google Gemini API Key for AI-driven Autonomous Remediation
    GEMINI_API_KEY: str = "default_gemini_key"

    # Celery & Redis Configuration
    REDIS_URL: str = "redis://localhost:6379/0"

    # Sandbox Base Storage Directory for isolated git checkouts and scans
    SANDBOX_BASE_DIR: str = "/tmp/gatekeeper_sandboxes"

    # AI Model Selection
    GEMINI_MODEL: str = "gemini-2.5-flash"

    # Check Run Name
    CHECK_RUN_NAME: str = "GateKeeper AI Security Gate"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )


settings = Settings()
