from typing import Optional, Dict, Any, List
from pydantic import BaseModel, Field


# ==========================================================
# Input Alert
# ==========================================================

class AlertObject(BaseModel):

    severity: int

    host: str
    agent_id: Optional[str] = None
    agent_ip: Optional[str] = None

    manager: Optional[str] = None

    timestamp: str

    user: Optional[str] = None
    target_user: Optional[str] = None

    process: Optional[str] = None
    command: Optional[str] = None

    rule: str
    description: str

    location: Optional[str] = None

    full_log: Optional[str] = None

    mitre: Dict[str, Any] = Field(default_factory=dict)

    raw: Dict[str, Any] = Field(default_factory=dict)


# ==========================================================
# Prioritization
# ==========================================================

class PrioritizationResult(BaseModel):

    suspicion_score: int

    classification: str


# ==========================================================
# Summary Agent
# ==========================================================

class IncidentSummary(BaseModel):

    title: str

    description: str

    severity_assessment: str


# ==========================================================
# MITRE Agent
# ==========================================================

class MitreTechnique(BaseModel):

    id: str

    name: str

    reason: str


# ==========================================================
# Investigation Agent
# ==========================================================

class InvestigationOutput(BaseModel):

    steps: List[str]


# ==========================================================
# Response Agent
# ==========================================================

class ResponseOutput(BaseModel):

    actions: List[str]


# ==========================================================
# Orchestrator Output
# ==========================================================

class OrchestratorOutput(BaseModel):

    summary: IncidentSummary

    mitre: List[MitreTechnique]

    investigation: InvestigationOutput

    response: ResponseOutput


# ==========================================================
# Evidence Fusion
# ==========================================================

class EvidenceFusionOutput(BaseModel):

    summary: IncidentSummary

    mitre: List[MitreTechnique]

    investigation: InvestigationOutput

    response: ResponseOutput

    evidence: List[str]

    missing_evidence: List[str]


# ==========================================================
# Trust Engine
# ==========================================================

class TrustAssessment(BaseModel):

    trust_score: int

    risk_score: int

    confidence: str

    evidence_strength: str

    reasons: List[str]

    evidence: List[str]

    missing_evidence: List[str]


class TrustExplanation(BaseModel):

    reason: List[str]

    uncertainty_reason: List[str]


# ==========================================================
# Final Report
# ==========================================================

class FinalReport(BaseModel):

    incident_summary: IncidentSummary

    mitre_mapping: List[MitreTechnique]

    investigation: InvestigationOutput

    response: ResponseOutput

    trust: TrustAssessment

    explanation: TrustExplanation


class DashboardModel(BaseModel):

    wazuh_status: str

    active_agents: int

    summary: str

    response_plan: List[str]

    trust_score: int

    confidence: str

    uncertainty_explanation: str

    priority: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[int] = None
    timestamp: Optional[str] = None
    host: Optional[str] = None
    agent_id: Optional[str] = None
    agent_ip: Optional[str] = None
    manager: Optional[str] = None
    user: Optional[str] = None
    target_user: Optional[str] = None
    rule_id: Optional[str] = None
    risk_score: Optional[int] = None
    confidence_percent: Optional[int] = None
    mitre: List[Dict[str, Any]] = Field(default_factory=list)
    investigation_plan: List[str] = Field(default_factory=list)
    evidence: List[str] = Field(default_factory=list)
    missing_evidence: List[str] = Field(default_factory=list)
    raw_event: Dict[str, Any] = Field(default_factory=dict)