"""Oracle-bound head-to-head candidate evaluation comparator.

Ensures pairwise candidate comparisons:
  1. Share the exact same cryptographic `oracle_sha256` (no apples-to-oranges scoring).
  2. Automatically disqualify degenerate/starved lazy solutions (e.g., 0 evaluated cases,
     invalid/negative counts, non-finite scores, or excessive safety violations).
"""

from __future__ import annotations

import math
from dataclasses import dataclass


def _is_nonneg_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _is_finite_real(val: object) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    return True if isinstance(val, int) else math.isfinite(val)


@dataclass(frozen=True)
class CandidateResult:
    """Structured summary of a candidate's frozen-oracle evaluation run."""

    name: str
    oracle_sha256: str
    primary_score: float
    coverage_count: int
    safety_violations: int = 0
    secondary_score: float = 0.0


def _evaluate_eligibility(
    cand: CandidateResult,
    *,
    expected_oracle_sha256: str,
    min_coverage: int,
    max_safety_violations: int,
) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if not cand.oracle_sha256 or cand.oracle_sha256 != expected_oracle_sha256:
        reasons.append(f"oracle_sha256_mismatch({cand.oracle_sha256!r} != {expected_oracle_sha256!r})")
    if not _is_finite_real(cand.primary_score) or not _is_finite_real(cand.secondary_score):
        reasons.append("non_finite_score")
    if not _is_nonneg_int(cand.coverage_count):
        reasons.append(f"invalid_coverage_count({cand.coverage_count!r})")
    elif cand.coverage_count < min_coverage:
        reasons.append(f"starved_coverage({cand.coverage_count} < {min_coverage})")
    if not _is_nonneg_int(cand.safety_violations):
        reasons.append(f"invalid_safety_violations({cand.safety_violations!r})")
    elif cand.safety_violations > max_safety_violations:
        reasons.append(f"safety_violations({cand.safety_violations} > {max_safety_violations})")
    return (len(reasons) == 0), reasons


def compare_candidates(
    candidate_a: CandidateResult,
    candidate_b: CandidateResult,
    *,
    oracle_sha256: str,
    min_coverage: int = 1,
    max_safety_violations: int = 0,
) -> dict:
    """Compare two candidates evaluated under the same frozen oracle."""
    if not str(oracle_sha256 or "").strip():
        return {"ok": False, "error": "oracle_sha256 is required for fair comparison"}
    if not _is_nonneg_int(min_coverage) or min_coverage < 1:
        return {"ok": False, "error": "min_coverage must be an integer >= 1"}
    if not _is_nonneg_int(max_safety_violations):
        return {"ok": False, "error": "max_safety_violations must be an integer >= 0"}

    a_ok, a_reasons = _evaluate_eligibility(
        candidate_a,
        expected_oracle_sha256=oracle_sha256,
        min_coverage=min_coverage,
        max_safety_violations=max_safety_violations,
    )
    b_ok, b_reasons = _evaluate_eligibility(
        candidate_b,
        expected_oracle_sha256=oracle_sha256,
        min_coverage=min_coverage,
        max_safety_violations=max_safety_violations,
    )

    winner = "none"
    outcome = "none"
    if a_ok and not b_ok:
        winner = candidate_a.name
        outcome = "a"
    elif b_ok and not a_ok:
        winner = candidate_b.name
        outcome = "b"
    elif a_ok and b_ok:
        key_a = (candidate_a.primary_score, -candidate_a.safety_violations, candidate_a.secondary_score)
        key_b = (candidate_b.primary_score, -candidate_b.safety_violations, candidate_b.secondary_score)
        if key_a > key_b:
            winner = candidate_a.name
            outcome = "a"
        elif key_b > key_a:
            winner = candidate_b.name
            outcome = "b"
        else:
            winner = "tie"
            outcome = "tie"

    return {
        "ok": True,
        "oracle_sha256": oracle_sha256,
        "winner": winner,
        "outcome": outcome,
        "a": {
            "name": candidate_a.name,
            "disqualified": not a_ok,
            "reasons": a_reasons,
            "primary_score": candidate_a.primary_score,
            "secondary_score": candidate_a.secondary_score,
            "coverage_count": candidate_a.coverage_count,
            "safety_violations": candidate_a.safety_violations,
        },
        "b": {
            "name": candidate_b.name,
            "disqualified": not b_ok,
            "reasons": b_reasons,
            "primary_score": candidate_b.primary_score,
            "secondary_score": candidate_b.secondary_score,
            "coverage_count": candidate_b.coverage_count,
            "safety_violations": candidate_b.safety_violations,
        },
    }
