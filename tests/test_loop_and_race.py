"""Tests for file-scoped LoopGuard and oracle-bound candidate comparison."""

from __future__ import annotations

import math
from pathlib import Path

from agent_eval_guard.loop_guard import LoopGuard, RootCauseDeclaration, is_infra_error
from agent_eval_guard.race import CandidateResult, compare_candidates


def test_patch_loop_gate_and_infra_exemption() -> None:
    guard = LoopGuard(max_error_strikes=2, max_knob_streak=3)

    # Transient infra timeouts never accumulate strikes; business AssertionError with 'timeout' DOES count!
    assert is_infra_error("HTTP 429 rate limit exceeded") is True
    assert is_infra_error("AssertionError: timeout must be positive") is False
    assert (
        is_infra_error(
            "Traceback (most recent call last):\n"
            '  File "tests/test_x.py", line 4, in test_timeout\n'
            "    assert timeout > 0\n"
            "AssertionError: timeout must be positive\n"
        )
        is False
    )
    for _ in range(5):
        guard.record_edit_outcome("src/a.py", error_sig="Connection timed out")
    assert guard.check_edit_allowed("src/a.py")["allowed"] is True

    # Two identical real errors seal ONLY src/a.py
    guard.record_edit_outcome("src/a.py", error_sig="AssertionError: expected 1")
    assert guard.check_edit_allowed("src/a.py")["allowed"] is True
    guard.record_edit_outcome("src/a.py", error_sig="AssertionError: expected 1")
    ver = guard.check_edit_allowed("src/a.py")
    assert ver["allowed"] is False
    assert ver["kind"] == "patch_loop_gate"
    assert guard.check_edit_allowed("src/b.py")["allowed"] is True

    # Placeholder root cause rejected
    bad = guard.declare_root_cause(
        RootCauseDeclaration(
            symptom="fix bug",
            broken_invariant="todo",
            structural_fix="retry",
            target_files=("src/a.py",),
        )
    )
    assert bad["ok"] is False
    assert guard.check_edit_allowed("src/a.py")["allowed"] is False

    # Valid root cause scoped to src/b.py must NOT unlock src/a.py
    other = guard.declare_root_cause(
        RootCauseDeclaration(
            symptom="Cache collision across versions in b.py",
            broken_invariant="Cache keys must include schema version prefix",
            structural_fix="Namespace cache key with schema_version in src/b.py",
            target_files=("src/b.py",),
        )
    )
    assert other["ok"] is True
    assert guard.check_edit_allowed("src/a.py")["allowed"] is False

    # Valid root cause for src/a.py unlocks src/a.py cleanly
    good = guard.declare_root_cause(
        RootCauseDeclaration(
            symptom="Parser drops negative exponents on float tokens",
            broken_invariant="Numeric regex must parse scientific notation signs",
            structural_fix="Update tokenizer regex in src/a.py to accept e[+-]?\\d+",
            target_files=("src/a.py",),
        )
    )
    assert good["ok"] is True
    assert "src/a.py" in good["unsealed_error"]
    assert guard.check_edit_allowed("src/a.py")["allowed"] is True


def test_loop_guard_path_normalization_and_posix_case_isolation(tmp_path: Path) -> None:
    # P1-8 regression: POSIX case-sensitive mode keeps Foo.py and foo.py distinct
    g_posix = LoopGuard(max_error_strikes=2, case_insensitive=False)
    g_posix.record_edit_outcome("src/Foo.py", error_sig="ValueError: bad")
    g_posix.record_edit_outcome("./src/../src/Foo.py", error_sig="ValueError: bad")
    assert g_posix.check_edit_allowed("src/Foo.py")["allowed"] is False
    assert g_posix.check_edit_allowed("src/foo.py")["allowed"] is True

    # With repo_root, absolute and relative paths resolve to the exact same key
    f = tmp_path / "src" / "a.py"
    f.parent.mkdir(parents=True)
    f.write_text("x = 1\n", encoding="utf-8")
    g_repo = LoopGuard(max_error_strikes=2, repo_root=tmp_path)
    g_repo.record_edit_outcome(f, error_sig="ValueError: x")
    g_repo.record_edit_outcome("src/a.py", error_sig="ValueError: x")
    assert g_repo.check_edit_allowed("./src/a.py")["allowed"] is False


def test_knob_tuning_local_optimum_gate_requires_domain_fields() -> None:
    guard = LoopGuard(max_error_strikes=2, max_knob_streak=3)
    for _ in range(3):
        guard.record_edit_outcome("src/knobs.py", knob_only=True)
    ver = guard.check_edit_allowed("src/knobs.py")
    assert ver["allowed"] is False
    assert ver["kind"] == "domain_local_optimum_gate"

    # Missing domain fields -> still blocked
    r1 = guard.declare_root_cause(
        RootCauseDeclaration(
            symptom="Three threshold tweaks yielded flat out-of-sample recall",
            broken_invariant="Scalar cutoff tuning cannot separate overlapping classes",
            structural_fix="Replace scalar cutoff with multi-feature classifier",
            target_files=("src/knobs.py",),
        )
    )
    assert r1["ok"] is False
    assert guard.check_edit_allowed("src/knobs.py")["allowed"] is False

    # Full domain declaration unlocks src/knobs.py
    r2 = guard.declare_root_cause(
        RootCauseDeclaration(
            symptom="Three threshold tweaks yielded flat out-of-sample recall",
            broken_invariant="Scalar cutoff tuning cannot separate overlapping classes",
            structural_fix="Expand feature horizon and add orthogonal signal feature",
            target_files=("src/knobs.py",),
            physical_invariant="True positive bursts exhibit sustained volume prior to peak",
            subspace_audit="Current training window truncates events older than 10 minutes",
            orthogonal_escape="Extend lookback horizon to 6 hours and add cross-entity graph degree",
        )
    )
    assert r2["ok"] is True
    assert guard.check_edit_allowed("src/knobs.py")["allowed"] is True


def test_race_comparator_blocks_starved_invalid_counts_and_handles_ties() -> None:
    oracle = "3858b0af1de86b79"
    lazy = CandidateResult("lazy_starved", oracle, primary_score=0.0, coverage_count=0, safety_violations=0)
    real = CandidateResult("candidate_v1", oracle, primary_score=0.42, coverage_count=14, safety_violations=0)
    res = compare_candidates(lazy, real, oracle_sha256=oracle, min_coverage=5)
    assert res["ok"] is True
    assert res["winner"] == "candidate_v1"
    assert res["outcome"] == "b"
    assert res["a"]["disqualified"] is True
    assert res["b"]["disqualified"] is False

    # Mismatched oracle hash or NaN score must be disqualified
    cheater = CandidateResult("wrong_oracle", "deadbeef00000000", primary_score=99.0, coverage_count=50)
    nan_cand = CandidateResult("nan_model", oracle, primary_score=math.nan, coverage_count=50)
    res2 = compare_candidates(cheater, nan_cand, oracle_sha256=oracle)
    assert res2["ok"] is True
    assert res2["winner"] == "none"
    assert res2["a"]["disqualified"] is True
    assert res2["b"]["disqualified"] is True

    # P1-9 regression: NaN coverage_count and negative safety_violations are disqualified!
    nan_cov = CandidateResult("nan_cov", oracle, primary_score=0.9, coverage_count=math.nan)  # type: ignore[arg-type]
    neg_viol = CandidateResult("neg_viol", oracle, primary_score=0.9, coverage_count=10, safety_violations=-1)
    res3 = compare_candidates(nan_cov, neg_viol, oracle_sha256=oracle)
    assert res3["winner"] == "none"
    assert res3["a"]["disqualified"] is True
    assert res3["b"]["disqualified"] is True

    # Exact tie returns winner="tie" and includes safety_violations & secondary_score
    t1 = CandidateResult("c1", oracle, primary_score=0.86, coverage_count=100, safety_violations=0, secondary_score=0.5)
    t2 = CandidateResult("c2", oracle, primary_score=0.86, coverage_count=100, safety_violations=0, secondary_score=0.5)
    res_tie = compare_candidates(t1, t2, oracle_sha256=oracle)
    assert res_tie["winner"] == "tie"
    assert res_tie["outcome"] == "tie"
    assert res_tie["a"]["secondary_score"] == 0.5
    assert res_tie["b"]["safety_violations"] == 0
