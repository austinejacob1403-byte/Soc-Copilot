from pydantic import BaseModel, Field
from typing import List, Optional, Any

class FusionOutput(BaseModel):
    summary: str
    mitre_analysis: str
    investigation_steps: List[str]
    response_actions: List[str]
    findings: List[str]
    evidence: List[str]

    # Backward compatibility fields to keep TrustEngine and PresentationLayer fully functional
    mitre: Optional[List[Any]] = Field(default_factory=list)
    missing_evidence: Optional[List[str]] = Field(default_factory=list)
