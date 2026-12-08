"""SecurityIQ AI reasoning service.

Scope is deliberately narrow. This service EXPLAINS and RANKS; it never
computes risk scores (those are deterministic and live in the API) and it has
no write path to response execution.

That last constraint is not a simplification — compendium p.35 states it as a
rule: AI may summarise, correlate, propose hypotheses and explain reasoning;
AI may NOT invent facts or sources, bypass policy or controls, expose Restricted
data, or execute high-impact actions without authority.
"""
from __future__ import annotations

import uuid

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import config
from app.grounding.gate import check as grounding_check
from app.models import ReasoningRequest, ReasoningResponse
from app.reasoning.hypotheses import generate_candidates, rank, recommend, score_hypothesis
from app.reasoning.receipt import build_receipt

MAY_NOT = [
    "Invent facts or sources",
    "Bypass policy or controls",
    "Expose Restricted data",
    "Execute high-impact action without authority",
]

app = FastAPI(
    title="SecurityIQ AI Reasoning",
    version="0.1.0",
    description="Structured, evidence-first reasoning. Advisory only.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3100", "http://localhost:8000"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "mode": config.AI_MODE,
        "llm_configured": config.llm_available(),
        "model_version": config.MODEL_VERSION,
        "rules_engine_version": config.RULES_ENGINE_VERSION,
        # Stated on the health endpoint so an operator can confirm the
        # constraint holds without reading the code.
        "advisory_only": True,
        "can_execute_actions": False,
    }


@app.post("/api/v1/reason", response_model=ReasoningResponse)
def reason(request: ReasoningRequest) -> ReasoningResponse:
    session_id = f"AIR-{uuid.uuid4().hex[:12].upper()}"

    # ── Deterministic path. Always runs, and is what the user sees unless the
    #    model-assisted answer survives the grounding gate. ──────────────────
    candidates = generate_candidates(request.subject_type, request.evidence, request.scores)
    scored = [score_hypothesis(h, request.evidence) for h in candidates]
    ranked = rank(scored)
    recommendation, uncertainty = recommend(ranked, request.scores)

    answer_mode = "rules_v1"
    degraded_reason = None
    policy_decisions = {"enforced": 0, "bypassed": 0, "grounding_gate": "not_applicable"}

    # ── Model-assisted path, gated. ────────────────────────────────────────
    if config.AI_MODE == "llm" and config.llm_available():
        valid_ids = {e.evidence_id for e in request.evidence}
        context_values = _context_numbers(request)

        draft = _draft_answer(recommendation, ranked)
        passed, reason = grounding_check(
            answer=draft,
            cited_ids=[i for h in ranked for i in h.evidence_ids],
            valid_ids=valid_ids,
            context_values=context_values,
        )
        policy_decisions["grounding_gate"] = "passed" if passed else "failed"
        if passed:
            answer_mode = "llm_v1"
            recommendation = draft
        else:
            # Degradation is visible. Silently handing back a weaker answer is
            # worse than the weaker answer itself.
            degraded_reason = reason
            policy_decisions["enforced"] = 1
    elif config.AI_MODE == "llm":
        degraded_reason = "AI_MODE=llm but no Azure OpenAI deployment is configured; using the deterministic path."

    receipt = build_receipt(
        session_id=session_id,
        model_version=config.MODEL_VERSION,
        rules_engine_version=config.RULES_ENGINE_VERSION,
        evidence=request.evidence,
        hypotheses=ranked,
        recommendation=recommendation,
        policy_decisions=policy_decisions,
    )

    return ReasoningResponse(
        subject_type=request.subject_type,
        subject_id=request.subject_id,
        hypotheses=ranked,
        recommendation=recommendation,
        uncertainty=uncertainty,
        answer_mode=answer_mode,
        degraded_reason=degraded_reason,
        advisory_only=True,
        may_not=MAY_NOT,
        receipt=receipt,
    )


def _context_numbers(request: ReasoningRequest) -> set[str]:
    """Every number the model is allowed to use, drawn from supplied context."""
    values: set[str] = set()

    def walk(node):
        if isinstance(node, dict):
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
        elif isinstance(node, (int, float)):
            values.add(str(node))

    walk(request.scores)
    walk(request.context)
    for e in request.evidence:
        values.add(str(e.confidence))
    return values


def _draft_answer(deterministic: str, ranked: list) -> str:
    """Placeholder for the model call.

    Returns the deterministic answer so the service is runnable and honest
    without an Azure OpenAI deployment. Wiring a real call here changes nothing
    else: the grounding gate already sits between the draft and the response.
    """
    return deterministic
