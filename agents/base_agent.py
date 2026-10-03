"""Standard Base Agent Interface for GateKeeper AI Analysis Agents."""

import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger("gatekeeper.agents.base")


class BaseAgent:
    """Reusable base interface for specialized DevSecOps analysis agents."""

    def __init__(self, name: str):
        self.name = name
        self.logger = logging.getLogger(f"gatekeeper.agents.{name.lower()}")

    def run(self, input_data: Any) -> Dict[str, Any]:
        """Execute the agent logic wrapped with execution metadata, timing, and error handling."""
        scan_id = getattr(input_data, "scan_id", None) or (
            input_data.get("scan_id") if isinstance(input_data, dict) else "SCAN-LOCAL"
        )
        start_dt = datetime.now(timezone.utc)
        start_ts = time.perf_counter()

        self.logger.info("[%s] %s starting execution...", scan_id, self.name)
        status = "SUCCESS"
        errors: List[str] = []
        findings: List[Any] = []
        evidence: List[Any] = []
        metadata: Dict[str, Any] = {}

        try:
            result = self.process(input_data)
            findings = result.get("findings", [])
            evidence = result.get("evidence", [])
            metadata = result.get("metadata", {})
            status = result.get("status", "SUCCESS")
        except Exception as exc:
            status = "FAILED"
            error_msg = f"Agent '{self.name}' encountered an unhandled exception: {exc}"
            self.logger.error("[%s] %s", scan_id, error_msg, exc_info=True)
            errors.append(str(exc))

        end_dt = datetime.now(timezone.utc)
        duration_ms = round((time.perf_counter() - start_ts) * 1000, 2)

        self.logger.info(
            "[%s] %s %s (findings: %d, duration: %.2f ms)",
            scan_id,
            self.name,
            status,
            len(findings),
            duration_ms,
        )

        return {
            "agent": self.name,
            "status": status,
            "findings": findings,
            "evidence": evidence,
            "metadata": {
                **metadata,
                "scan_id": scan_id,
                "start_time": start_dt.isoformat(),
                "end_time": end_dt.isoformat(),
                "duration_ms": duration_ms,
                "errors": errors,
            },
        }

    def process(self, input_data: Any) -> Dict[str, Any]:
        """Processing logic implemented by subclasses."""
        raise NotImplementedError("Subclasses must implement process()")
