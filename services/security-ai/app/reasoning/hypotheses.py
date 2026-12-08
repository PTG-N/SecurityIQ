"""Structured reasoning over evidence.

Implements the framework on compendium p.35: observations become normalised
facts, facts are placed in entity/relationship context, candidate hypotheses are
generated and ranked, each is tested against evidence, and the result carries a
calibrated confidence with its uncertainty stated.

The scoring rule is the document's own:

    net confidence = max(0, support - contradiction)

which has a property worth naming: evidence that BOTH supports and contradicts
a hypothesis yields low net confidence rather than an average. Averaging would
let strong contradicting evidence be washed out by strong supporting evidence,
which is exactly the failure mode that produces confident wrong answers.
"""
from __future__ import annotations

from app.models import Evidence, Hypothesis

# Weight by role. `missing` evidence reduces confidence: an expected artefact
# that is absent is informative, not neutral.
ROLE_WEIGHT: dict[str, float] = {
    "supporting": 1.0,
    "contradicting": -1.0,
    "missing": -0.4,
    "stale": 0.3,      # still counts, but discounted for age
    "inferred": 0.5,   # derived by correlation, not directly observed
}


def confidence_label(net: float) -> str:
    if net >= 0.66:
        return "HIGH"
    if net >= 0.33:
        return "MEDIUM"
    return "LOW"


def score_hypothesis(hypothesis: Hypothesis, evidence: list[Evidence]) -> Hypothesis:
    """Score one hypothesis against the evidence it cites."""
    cited = [e for e in evidence if e.evidence_id in hypothesis.evidence_ids]

    support = 0.0
    contradiction = 0.0
    for item in cited:
        weight = ROLE_WEIGHT.get(item.role, 0.0)
        contribution = abs(weight) * item.confidence
        if weight >= 0:
            support += contribution
        else:
            contradiction += contribution

    # Normalise into 0..1 so the label bands mean the same thing regardless of
    # how many evidence items happened to be attached.
    total = max(len(cited), 1)
    hypothesis.support = round(min(support / total, 1.0), 2)
    hypothesis.contradiction = round(min(contradiction / total, 1.0), 2)
    hypothesis.net_confidence = round(max(0.0, hypothesis.support - hypothesis.contradiction), 2)
    hypothesis.confidence_label = confidence_label(hypothesis.net_confidence)
    return hypothesis


def generate_candidates(subject_type: str, evidence: list[Evidence], scores: dict) -> list[Hypothesis]:
    """Generate the standing candidate set.

    Deliberately generates COMPETING hypotheses including benign ones. A
    reasoning engine that only ever proposes "compromise" will find compromise
    everywhere, and an analyst who is only shown one explanation has not been
    given a decision — they have been given an instruction.
    """
    ids = [e.evidence_id for e in evidence]
    candidates: list[Hypothesis] = [
        Hypothesis(
            hypothesis_id="H1",
            summary="Legitimate, approved activity — the deviation has a benign operational explanation.",
            evidence_ids=ids,
        ),
        Hypothesis(
            hypothesis_id="H2",
            summary="Misconfiguration or drift — a control is absent or an integration has incorrect scope.",
            evidence_ids=ids,
        ),
        Hypothesis(
            hypothesis_id="H3",
            summary="Compromised identity or session — an adversary is exploring or exfiltrating.",
            evidence_ids=ids,
        ),
    ]

    if subject_type == "ai_agent":
        candidates.append(
            Hypothesis(
                hypothesis_id="H4",
                summary="Agent intent drift — observed behaviour has diverged from declared purpose without malice.",
                evidence_ids=ids,
            )
        )

    return candidates


def rank(hypotheses: list[Hypothesis]) -> list[Hypothesis]:
    return sorted(hypotheses, key=lambda h: h.net_confidence, reverse=True)


def recommend(ranked: list[Hypothesis], scores: dict) -> tuple[str, str]:
    """Produce a recommendation and an explicit statement of uncertainty.

    Note what this never does: conclude compromise. p.35's worked example
    recommends "investigate before concluding" precisely because the evidence
    supported no hypothesis strongly. Manufacturing a verdict from weak evidence
    is the failure this whole framework exists to prevent.
    """
    if not ranked:
        return (
            "Insufficient evidence to form a hypothesis. Collect more before acting.",
            "No evidence was supplied.",
        )

    top = ranked[0]
    runner_up = ranked[1] if len(ranked) > 1 else None

    if top.net_confidence < 0.33:
        return (
            "Investigate before concluding. No hypothesis is supported strongly enough to act on.",
            "All candidate hypotheses scored LOW. Evidence is insufficient or mutually contradictory.",
        )

    if runner_up and (top.net_confidence - runner_up.net_confidence) < 0.15:
        return (
            f"Investigate. {top.hypothesis_id} and {runner_up.hypothesis_id} are not separable on current evidence.",
            f"{top.hypothesis_id} ({top.net_confidence}) and {runner_up.hypothesis_id} "
            f"({runner_up.net_confidence}) are within 0.15 of each other.",
        )

    residual = scores.get("residualScore")
    urgency = ""
    if isinstance(residual, (int, float)) and residual >= 65:
        urgency = " Residual risk is HIGH or above — prioritise accordingly."

    return (
        f"Most consistent explanation is {top.hypothesis_id}: {top.summary}{urgency}",
        f"Confidence {top.confidence_label} ({top.net_confidence}). "
        f"Competing hypotheses remain open and this is advisory only.",
    )
