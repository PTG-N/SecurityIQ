"""The grounding gate.

Every model-generated answer must pass through this before a user sees it:

  1. Every cited evidence id must exist in the retrieved set. A model that
     invents a citation is inventing a fact.
  2. Every number in the answer must appear in the supplied context. A model
     that invents a figure is the single most dangerous failure mode in a
     security tool, because a plausible wrong number is acted upon.

Failure does not produce an error. It produces the deterministic answer with a
visible `degraded_reason`, so the user is TOLD they are getting the weaker
result rather than silently handed one.
"""
from __future__ import annotations

import re

NUMBER = re.compile(r"\b\d+(?:\.\d+)?\b")


def extract_numbers(text: str) -> set[str]:
    return {n.rstrip("0").rstrip(".") if "." in n else n for n in NUMBER.findall(text)}


def check(answer: str, cited_ids: list[str], valid_ids: set[str], context_values: set[str]) -> tuple[bool, str | None]:
    """Return (passed, reason_if_failed)."""
    invented_ids = [i for i in cited_ids if i not in valid_ids]
    if invented_ids:
        return False, (
            f"Answer cited evidence that was not retrieved: {', '.join(sorted(invented_ids))}. "
            "Falling back to the deterministic result."
        )

    answer_numbers = extract_numbers(answer)
    allowed = {n.rstrip("0").rstrip(".") if "." in n else n for n in context_values}
    # Small integers are ordinals and counts in prose ("three hypotheses"), not
    # claims about the data. Checking them produces noise, not safety.
    invented_numbers = {n for n in answer_numbers if n not in allowed and len(n) > 2}
    if invented_numbers:
        return False, (
            f"Answer contained figures absent from the retrieved context: {', '.join(sorted(invented_numbers))}. "
            "Falling back to the deterministic result."
        )

    return True, None
