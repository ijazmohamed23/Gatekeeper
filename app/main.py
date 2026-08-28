"""FastAPI Application Entrypoint for GateKeeper AI."""

import logging
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.webhook import router as webhook_router
from app.config import settings

# Configure logging format
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("gatekeeper.main")

app = FastAPI(
    title="GateKeeper AI",
    description="Agentic DevSecOps Security Gate Platform with AST Reachability & Gemini 2.5 Remediation",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

# Enable CORS for webhooks & integration dashboards
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include API Routers
app.include_router(webhook_router, prefix="/api/v1", tags=["Webhook"])


@app.get("/health", tags=["Health"])
async def health_check():
    """Health check endpoint for container orchestrators and load balancers."""
    return {
        "status": "healthy",
        "service": "gatekeeper-ai",
        "version": "1.0.0",
        "sandbox_base_dir": settings.SANDBOX_BASE_DIR,
    }


@app.get("/", tags=["Root"])
async def root():
    """Root metadata endpoint."""
    return {
        "name": "GateKeeper AI",
        "tagline": "Autonomous DevSecOps Security Gate Platform",
        "status": "online",
        "docs": "/docs",
    }
