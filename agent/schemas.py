"""Pydantic contracts shared across the agent. Brief schemas are added in Phase 3."""
from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, ConfigDict


class Scope(BaseModel):
    """Trusted investigation scope, resolved from the alert in Python (never from the LLM)."""
    model_config = ConfigDict(frozen=True)
    investigation_id: str
    alert_id: str
    transaction_id: str
    customer_id: str
    device_id: Optional[str]
    merchant_id: str
    as_of: str                     # transaction timestamp; history must be strictly earlier
    agent_version: str
    currency: str = "USD"


class ToolResult(BaseModel):
    tool: str
    ok: bool
    data: Optional[dict[str, Any]] = None
    evidence_ref: Optional[str] = None
    error_category: Optional[str] = None   # SCOPE_VIOLATION, INVALID_PARAMS, UNKNOWN_TOOL, LIMIT_EXCEEDED, TIMEOUT, ...
    error: Optional[str] = None
    record_count: int = 0
    fields: list[str] = []
    duration_ms: float = 0.0
    attempts: int = 1
    rejected: bool = False                 # True when blocked by the gateway (security / validation)


# ---------------------------------------------------------------- investigation brief
from typing import Literal, Union  # noqa: E402

from pydantic import Field  # noqa: E402

Action = Literal["APPROVE", "DECLINE", "ESCALATE"]


class Claim(BaseModel):
    """A material factual claim. `field`/`value` point at the exact source value so code can verify it."""
    text: str = Field(max_length=260)
    evidence_refs: list[str] = Field(min_length=1, max_length=4)
    field: Optional[str] = None            # "<tool>.<path>", e.g. get_device_fingerprint.trusted_device
    value: Optional[Union[bool, int, float, str]] = None


class PolicyCitation(BaseModel):
    policy_id: str
    applies_because: str = Field(max_length=240)


class PrecedentCitation(BaseModel):
    case_id: str
    verified_outcome: str
    relevance: str = Field(max_length=240)


class LLMBrief(BaseModel):
    """What the model is allowed to author. Everything else in Brief is filled by code."""
    key_indicators: list[Claim] = []
    supporting: list[Claim] = []
    contradicting: list[Claim] = []
    policies: list[PolicyCitation] = []
    precedents: list[PrecedentCitation] = []
    justification: str = Field(default="", max_length=700)


class SimilarCase(BaseModel):
    case_id: str
    fraud_category: str
    verified_outcome: str
    combined: float
    semantic: float
    structured: float
    matching: list[str]
    differing: list[str]
    policy_refs: list[str] = []
    summary: str = ""


class Brief(BaseModel):
    alert_id: str
    investigation_id: str
    transaction_summary: str
    risk_level: str
    risk_score: int
    risk_score_note: str = "Ordinal indicator-weight score (0-100). NOT a fraud probability."
    recommendation: Action
    llm_proposed_recommendation: Optional[Action] = None
    recommendation_confidence: Optional[float] = None
    confidence_source: str = "deterministic: 0.4*evidence completeness + 0.4*indicator agreement + 0.2*policy support (uncalibrated)"
    key_indicators: list[Claim] = []
    supporting_evidence: list[Claim] = []
    contradicting_evidence: list[Claim] = []
    transaction_history: dict = {}
    device_info: dict = {}
    merchant_info: dict = {}
    authentication_info: dict = {}
    policies: list[PolicyCitation] = []
    precedents: list[PrecedentCitation] = []
    similar_fraud_cases: list[SimilarCase] = []
    missing_information: list[str] = []
    escalation_reasons: list[str] = []
    justification: str = ""
    agent_version: str
    model_route: str
    generation_mode: Literal["LLM", "RULES_ONLY", "FALLBACK"] = "LLM"
    investigation_duration_s: Optional[float] = None
    fallback_status: str = "NONE"
    human_review_required: bool = True
    unsupported_claims_removed: int = 0
