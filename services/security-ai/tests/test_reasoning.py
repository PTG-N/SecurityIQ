"""Tests for the reasoning framework and the grounding gate."""
from datetime import datetime, timezone

from app.grounding.gate import check
from app.models import Evidence, Hypothesis
from app.reasoning.hypotheses import rank, recommend, score_hypothesis


def evidence(eid: str, role: str, confidence: float = 1.0) -> Evidence:
    return Evidence(
        evidence_id=eid, role=role, summary=f"{role} evidence",
        source="test", observed_at=datetime.now(timezone.utc), confidence=confidence,
    )


def test_net_confidence_is_support_minus_contradiction():
    ev = [evidence("E1", "supporting"), evidence("E2", "supporting")]
    h = score_hypothesis(Hypothesis(hypothesis_id="H1", summary="x", evidence_ids=["E1", "E2"]), ev)
    assert h.support == 1.0
    assert h.contradiction == 0.0
    assert h.net_confidence == 1.0


def test_net_confidence_never_goes_negative():
    ev = [evidence("E1", "contradicting"), evidence("E2", "contradicting")]
    h = score_hypothesis(Hypothesis(hypothesis_id="H1", summary="x", evidence_ids=["E1", "E2"]), ev)
    assert h.net_confidence == 0.0


def test_conflicting_evidence_yields_low_confidence_not_an_average():
    """Strong evidence on both sides must NOT average into moderate confidence."""
    ev = [evidence("E1", "supporting"), evidence("E2", "contradicting")]
    h = score_hypothesis(Hypothesis(hypothesis_id="H1", summary="x", evidence_ids=["E1", "E2"]), ev)
    assert h.net_confidence == 0.0
    assert h.confidence_label == "LOW"


def test_missing_evidence_reduces_confidence():
    with_missing = score_hypothesis(
        Hypothesis(hypothesis_id="H1", summary="x", evidence_ids=["E1", "E2"]),
        [evidence("E1", "supporting"), evidence("E2", "missing")],
    )
    without = score_hypothesis(
        Hypothesis(hypothesis_id="H2", summary="x", evidence_ids=["E1"]),
        [evidence("E1", "supporting")],
    )
    assert with_missing.net_confidence < without.net_confidence


def test_stale_evidence_is_discounted_not_ignored():
    stale = score_hypothesis(
        Hypothesis(hypothesis_id="H1", summary="x", evidence_ids=["E1"]),
        [evidence("E1", "stale")],
    )
    fresh = score_hypothesis(
        Hypothesis(hypothesis_id="H2", summary="x", evidence_ids=["E1"]),
        [evidence("E1", "supporting")],
    )
    assert 0 < stale.net_confidence < fresh.net_confidence


def test_weak_evidence_recommends_investigation_not_a_verdict():
    ranked = rank([
        score_hypothesis(Hypothesis(hypothesis_id="H1", summary="a", evidence_ids=["E1"]),
                         [evidence("E1", "contradicting")]),
    ])
    recommendation, uncertainty = recommend(ranked, {})
    assert "Investigate before concluding" in recommendation
    assert "insufficient" in uncertainty.lower() or "LOW" in uncertainty


def test_inseparable_hypotheses_recommend_investigation():
    ev = [evidence("E1", "supporting")]
    a = score_hypothesis(Hypothesis(hypothesis_id="H1", summary="a", evidence_ids=["E1"]), ev)
    b = score_hypothesis(Hypothesis(hypothesis_id="H2", summary="b", evidence_ids=["E1"]), ev)
    recommendation, _ = recommend(rank([a, b]), {})
    assert "not separable" in recommendation


# ── Grounding gate ─────────────────────────────────────────────────────────

def test_gate_rejects_invented_citation():
    passed, reason = check("See E9", cited_ids=["E9"], valid_ids={"E1"}, context_values=set())
    assert passed is False
    assert "not retrieved" in reason


def test_gate_rejects_invented_figure():
    passed, reason = check(
        "Residual risk is 99999.",
        cited_ids=["E1"], valid_ids={"E1"}, context_values={"59.8"},
    )
    assert passed is False
    assert "absent from the retrieved context" in reason


def test_gate_accepts_grounded_answer():
    passed, reason = check(
        "Residual risk is 59.8 based on E1.",
        cited_ids=["E1"], valid_ids={"E1"}, context_values={"59.8"},
    )
    assert passed is True
    assert reason is None


def test_gate_ignores_small_ordinals_in_prose():
    passed, _ = check(
        "Three hypotheses were considered.",
        cited_ids=[], valid_ids=set(), context_values=set(),
    )
    assert passed is True
