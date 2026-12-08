"""Wire contracts for the reasoning service.

Uses typing.Optional rather than the `X | None` shorthand so the service runs
on Python 3.9 as well as 3.11+. Pydantic evaluates these annotations at
runtime, so `from __future__ import annotations` would not help here.
"""
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

EvidenceRole = Literal["supporting", "contradicting", "missing", "stale", "inferred"]


class Evidence(BaseModel):
    """One piece of evidence, with the role it plays in a hypothesis.

    Provenance is required, not optional. Evidence without a source cannot be
    weighed, and a hypothesis built on unsourced evidence is a guess wearing a
    confidence score.
    """

    evidence_id: str
    role: EvidenceRole
    summary: str
    source: str
    observed_at: Optional[datetime] = None
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)


class Hypothesis(BaseModel):
    hypothesis_id: str
    summary: str
    evidence_ids: List[str] = []
    support: float = Field(default=0.0, ge=0.0, le=1.0)
    contradiction: float = Field(default=0.0, ge=0.0, le=1.0)
    net_confidence: float = 0.0
    confidence_label: str = "LOW"


class ReasoningRequest(BaseModel):
    subject_type: str
    subject_id: str
    question: str = "What is happening and what should be done?"
    evidence: List[Evidence] = []
    # Scores already computed by the deterministic engines in the API. The AI
    # layer explains and ranks; it never recomputes risk.
    scores: Dict[str, Any] = {}
    context: Dict[str, Any] = {}


class AuditReceipt(BaseModel):
    # `model_version` collides with pydantic's protected `model_` namespace.
    # The field name comes from the compendium's audit receipt and is worth
    # keeping verbatim, so the namespace guard is relaxed instead.
    model_config = {"protected_namespaces": ()}

    """Tamper-evident record of one reasoning run.

    Without this, an AI recommendation is an assertion nobody can audit. With
    it, you can answer which model, which rules, which evidence and which
    policy decisions stood behind a conclusion.
    """

    session_id: str
    model_version: str
    rules_engine_version: str
    prompt_hash: Optional[str] = None
    evidence_ids: List[str]
    source_count: int
    evidence_item_count: int
    first_seen: Optional[datetime] = None
    last_updated: datetime
    policy_decisions: Dict[str, Any]
    receipt_hash: str


class ReasoningResponse(BaseModel):
    subject_type: str
    subject_id: str
    hypotheses: List[Hypothesis]
    recommendation: str
    uncertainty: str
    answer_mode: Literal["rules_v1", "llm_v1"]
    degraded_reason: Optional[str] = None
    # Restated on every response. p.35 is explicit that AI outputs are advisory
    # and subject to policy, controls and human approval.
    advisory_only: bool = True
    may_not: List[str]
    receipt: AuditReceipt
