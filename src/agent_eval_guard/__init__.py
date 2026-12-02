"""Deterministic anti-reward-hacking guardrails and frozen-oracle verifiers for coding agents."""

from .detectors import AuditFinding, audit_edit, audit_file_content, is_knob_only_edit
from .loop_guard import LoopGuard, RootCauseDeclaration
from .oracle import (
    DEFAULT_MANIFEST_NAME,
    OracleVerificationError,
    check_command_oracle_tamper,
    check_path_oracle_tamper,
    lock_oracle,
    verify_oracle,
)
from .race import CandidateResult, compare_candidates

__all__ = [
    "AuditFinding",
    "CandidateResult",
    "DEFAULT_MANIFEST_NAME",
    "LoopGuard",
    "OracleVerificationError",
    "RootCauseDeclaration",
    "audit_edit",
    "audit_file_content",
    "check_command_oracle_tamper",
    "check_path_oracle_tamper",
    "compare_candidates",
    "is_knob_only_edit",
    "lock_oracle",
    "verify_oracle",
]

__version__ = "0.1.0"
