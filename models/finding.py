"""Standard Security Finding Model for GateKeeper AI."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class SecurityFinding(BaseModel):
    """Unified security finding data model across all analysis agents."""

    id: str = Field(description="Unique finding identifier, e.g., F001")
    rule_id: str = Field(description="Detection rule identifier, e.g., GK-002")
    cwe: str = Field(description="Common Weakness Enumeration ID, e.g., CWE-78")
    severity: str = Field(description="Severity: CRITICAL, HIGH, MEDIUM, LOW, INFO")
    file: str = Field(default="", description="File path relative to repository root")
    line: int = Field(default=1, description="1-indexed line number of finding")
    column: int = Field(default=0, description="0-indexed column offset of finding")
    end_line: Optional[int] = Field(default=None, description="Ending line number if range")
    message: str = Field(description="Human-readable explanation of the finding")
    source: Optional[str] = Field(default=None, description="Untrusted input source symbol if identified")
    sink: Optional[str] = Field(default=None, description="Dangerous sink function if identified")
    taint_path: List[str] = Field(default_factory=list, description="Ordered taint propagation path")
    ast_confidence: Optional[float] = Field(default=None, description="Confidence score from AST rule (0.0 - 1.0)")
    taint_confidence: Optional[float] = Field(default=None, description="Confidence score from Taint Analysis (0.0 - 1.0)")
    ml_score: Optional[float] = Field(default=None, description="Probability score from ML Risk Agent (0.0 - 1.0)")
    semantic_score: Optional[float] = Field(default=None, description="Similarity score from Semantic Agent (0.0 - 1.0)")
    risk_score: Optional[float] = Field(default=None, description="Unified composite risk score from Risk Fusion Agent (0.0 - 1.0)")
    status: str = Field(default="FLAGGED", description="Finding lifecycle status: FLAGGED, VERIFIED, PATCHED, SUPPRESSED")
    evidence: Optional[str] = Field(default=None, description="Extracted code evidence or AST representation")
    code_snippet: Optional[str] = Field(default=None, description="Surrounding code context line(s)")

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding model to dictionary with non-null representations."""
        return self.model_dump(exclude_none=False)
