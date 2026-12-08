"""Tamper-evident audit receipt for a reasoning run (compendium p.35)."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from app.models import AuditReceipt, Evidence


def stable_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def build_receipt(
    session_id: str,
    model_version: str,
    rules_engine_version: str,
    evidence: list[Evidence],
    hypotheses: list,
    recommendation: str,
    policy_decisions: dict,
    prompt_hash: str | None = None,
) -> AuditReceipt:
    evidence_ids = [e.evidence_id for e in evidence]
    sources = {e.source for e in evidence}
    observed = [e.observed_at for e in evidence if e.observed_at]

    body = stable_json(
        {
            "session_id": session_id,
            "model_version": model_version,
            "rules_engine_version": rules_engine_version,
            "evidence_ids": sorted(evidence_ids),
            "hypotheses": [h.model_dump() for h in hypotheses],
            "recommendation": recommendation,
            "policy_decisions": policy_decisions,
            "prompt_hash": prompt_hash,
        }
    )

    return AuditReceipt(
        session_id=session_id,
        model_version=model_version,
        rules_engine_version=rules_engine_version,
        prompt_hash=prompt_hash,
        evidence_ids=evidence_ids,
        source_count=len(sources),
        evidence_item_count=len(evidence),
        first_seen=min(observed) if observed else None,
        last_updated=datetime.now(timezone.utc),
        policy_decisions=policy_decisions,
        receipt_hash=hashlib.sha256(body.encode("utf-8")).hexdigest(),
    )
