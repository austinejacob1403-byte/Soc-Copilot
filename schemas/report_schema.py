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

class RepresentativeEvidence(BaseModel):
    representative_alert: AlertObject
    highest_severity_alert: AlertObject
    users: List[str] = Field(default_factory=list)
    processes: List[str] = Field(default_factory=list)
    commands: List[str] = Field(default_factory=list)
    files: List[str] = Field(default_factory=list)
    ips: List[str] = Field(default_factory=list)
    timeline_summary: str = ""
    correlated_evidence: List[str] = Field(default_factory=list)


class LLMTrustInput(BaseModel):
    evidence: RepresentativeEvidence
    incident_id: str
    occurrence_count: int
    analysis_version: int
    agent_outputs: Dict[str, Any] = Field(default_factory=dict)
    fusion_output: Dict[str, Any] = Field(default_factory=dict)
    mitre_enrichment: List[Dict[str, Any]] = Field(default_factory=list)


class PrioritizationResult(BaseModel):

    suspicion_score: int

    classification: str

    routing_reason: Optional[str] = None

    incident: Any = None

    requires_llm: bool = True

    decision_path: List[str] = Field(default_factory=list)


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

    # New high-maturity claim-based fields
    factual_precision: float = 0.0
    contradiction_rate: float = 0.0
    verification_coverage: float = 0.0
    safety_multiplier: float = 1.0
    analyst_decision: str = "REVIEW"
    claims: List[Dict[str, Any]] = Field(default_factory=list)

    # Hierarchical Trust Engine Fields
    EvidenceTrust: float = 0.0
    ReasoningTrust: float = 0.0
    SafetyTrust: float = 0.0
    FinalTrust: float = 0.0
    TrustLevel: str = "Moderate"
    ConfidenceLevel: str = "Moderate"
    EvidenceMetrics: Dict[str, float] = Field(default_factory=dict)
    ReasoningMetrics: Dict[str, float] = Field(default_factory=dict)
    SafetyMetrics: Dict[str, float] = Field(default_factory=dict)
    Explainability: Dict[str, Any] = Field(default_factory=dict)

    # New fields with defaults for backward compatibility
    trust_level: Optional[str] = None
    trust_version: str = "v2.0"
    metrics: Optional[Dict[str, int]] = None
    trust_reasons: Optional[List[str]] = None
    trust_gap_analysis: Optional[List[str]] = None
    trust_recoverability: Optional[int] = None
    trust_improvement_guidance: Optional[List[str]] = None
    analyst_recommendation: Optional[str] = None
    evidence_completeness: Optional[Any] = None

    # E2E metric fields requested by the user
    evidence_fidelity: float = 0.0
    grounding: float = 0.0
    hallucination: float = 0.0
    coverage: float = 0.0
    consistency: float = 0.0
    specificity: float = 0.0
    information_density: float = 0.0

    # Redesigned deterministic Trust Engine fields
    explainability: Dict[str, Any] = Field(default_factory=dict)
    supported_entities_count: int = 0
    unsupported_entities_count: int = 0
    contradicted_entities_count: int = 0
    available_entities_count: int = 0
    referenced_entities_count: int = 0
    generated_entities_count: int = 0
    expected_attributes_count: int = 0
    covered_attributes_count: int = 0
    entity_precision: float = 0.0

    def __getitem__(self, key):
        if key in self.__dict__:
            return getattr(self, key)
        raise KeyError(key)

    def keys(self):
        return self.__dict__.keys()

    def get(self, key, default=None):
        return getattr(self, key, default)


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

    summary: Optional[str] = None

    response_plan: List[str] = Field(default_factory=list)

    trust_score: Optional[int] = None

    confidence: Optional[str] = None

    uncertainty_explanation: Optional[str] = None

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
    trust: Optional[TrustAssessment] = None

    # New Incident Correlation & Aggregation Fields
    incident_id: Optional[str] = None
    occurrence_count: int = 1
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    analysis_version: int = 0
    incident_status: Optional[str] = None
    timeline: List[Dict[str, Any]] = Field(default_factory=list)