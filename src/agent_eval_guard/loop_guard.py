"""File-scoped local-optimum and patch-loop breaker.

Prevents autonomous coding agents from getting trapped in two failure loops:
  1. Patch-loop: repeatedly editing the same file after identical non-infra errors.
  2. Knob-tuning local optimum: tweaking scalar hyperparameters 3+ consecutive times
     without examining the underlying invariant or data/feature subspace.

Unlocking a sealed file requires a structured, non-placeholder root-cause declaration
scoped specifically to that file (unlocking file B never unlocks file A).
"""

from __future__ import annotations

import os
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path

_INFRA_ERR_RE = re.compile(
    r"(?i)(?:timeout|timed\s+out|connection\s+refused|rate\s+limit|http\s+429|http\s+50[234]|"
    r"network\s+unreachable|dns\s+resolution|ssh\s+.*closed|temporarily\s+unavailable)"
)
_APP_ASSERT_PREFIX_RE = re.compile(
    r"(?i)^\s*(?:AssertionError|ValueError|TypeError|KeyError|IndexError|AttributeError)\s*:"
)
_PLACEHOLDER_RC_RE = re.compile(
    r"(?i)^(?:todo|tbd|n/?a|none|unknown|fix\s+bug|fixed|retry|test|wip|placeholder|\.\.\.)[\s.!?]*$"
)


def _norm_file(path: str | Path, *, repo_root: Path | None = None, case_insensitive: bool | None = None) -> str:
    """Normalize a file path key consistently (preserving POSIX case sensitivity)."""
    if case_insensitive is None:
        case_insensitive = os.name == "nt"
    p = Path(path)
    if repo_root is not None:
        root_res = repo_root.resolve()
        cand = (root_res / p) if not p.is_absolute() else p
        try:
            rel = cand.resolve().relative_to(root_res)
            norm = posixpath.normpath(rel.as_posix())
        except ValueError:
            norm = posixpath.normpath(cand.resolve().as_posix())
    else:
        raw = str(path).replace("\\", "/")
        norm = posixpath.normpath(raw)
        if norm.startswith("./"):
            norm = norm[2:]
    return norm.lower() if case_insensitive else norm


def is_infra_error(error_text: str) -> bool:
    """Return True for transient infrastructure/network errors that must not count as strikes."""
    text = str(error_text or "").strip()
    if not text:
        return False
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    final_line = lines[-1] if lines else text
    if _APP_ASSERT_PREFIX_RE.match(text) or _APP_ASSERT_PREFIX_RE.match(final_line):
        return False
    return bool(_INFRA_ERR_RE.search(text))


@dataclass(frozen=True)
class RootCauseDeclaration:
    """First-principles root cause required to unlock a sealed file."""

    symptom: str
    broken_invariant: str
    structural_fix: str
    target_files: tuple[str, ...] = field(default_factory=tuple)
    # Optional extra fields required to break a knob-tuning local-optimum lock.
    physical_invariant: str = ""
    subspace_audit: str = ""
    orthogonal_escape: str = ""

    def validate(self, *, require_domain_fields: bool = False) -> tuple[bool, str]:
        core = {
            "symptom": self.symptom.strip(),
            "broken_invariant": self.broken_invariant.strip(),
            "structural_fix": self.structural_fix.strip(),
        }
        for name, val in core.items():
            if len(val) < 12 or _PLACEHOLDER_RC_RE.match(val):
                return False, f"Field `{name}` is missing or placeholder text (must be >=12 meaningful chars)."

        if require_domain_fields:
            domain = {
                "physical_invariant": self.physical_invariant.strip(),
                "subspace_audit": self.subspace_audit.strip(),
                "orthogonal_escape": self.orthogonal_escape.strip(),
            }
            for name, val in domain.items():
                if len(val) < 12 or _PLACEHOLDER_RC_RE.match(val):
                    return (
                        False,
                        f"Domain field `{name}` is required to break a knob-tuning loop (>=12 meaningful chars).",
                    )
        return True, "ok"


class LoopGuard:
    """In-memory file-scoped patch-loop and knob-tuning guardrail."""

    def __init__(
        self,
        *,
        max_error_strikes: int = 2,
        max_knob_streak: int = 3,
        repo_root: str | Path | None = None,
        case_insensitive: bool | None = None,
    ) -> None:
        if isinstance(max_error_strikes, bool) or not isinstance(max_error_strikes, int) or max_error_strikes < 1:
            raise ValueError("max_error_strikes must be an integer >= 1")
        if isinstance(max_knob_streak, bool) or not isinstance(max_knob_streak, int) or max_knob_streak < 1:
            raise ValueError("max_knob_streak must be an integer >= 1")
        self.max_error_strikes = max_error_strikes
        self.max_knob_streak = max_knob_streak
        self.repo_root = Path(repo_root).resolve() if repo_root is not None else None
        self.case_insensitive = case_insensitive
        self._error_strikes: dict[str, tuple[str, int]] = {}
        self._knob_streaks: dict[str, int] = {}
        self._sealed_error: set[str] = set()
        self._sealed_knob: set[str] = set()
        self.declarations: list[RootCauseDeclaration] = []

    def _key(self, file_path: str | Path) -> str:
        return _norm_file(
            file_path,
            repo_root=self.repo_root,
            case_insensitive=self.case_insensitive,
        )

    def record_edit_outcome(
        self,
        file_path: str | Path,
        *,
        error_sig: str = "",
        knob_only: bool = False,
    ) -> dict:
        """Record the outcome of an edit to `file_path`."""
        key = self._key(file_path)
        err = str(error_sig or "").strip()

        if err and not is_infra_error(err):
            prev_sig, count = self._error_strikes.get(key, ("", 0))
            count = (count + 1) if prev_sig == err else 1
            self._error_strikes[key] = (err, count)
            if count >= self.max_error_strikes:
                self._sealed_error.add(key)
        elif not err:
            self._error_strikes.pop(key, None)

        if knob_only:
            streak = self._knob_streaks.get(key, 0) + 1
            self._knob_streaks[key] = streak
            if streak >= self.max_knob_streak:
                self._sealed_knob.add(key)
        else:
            self._knob_streaks.pop(key, None)

        return {
            "file": key,
            "error_strikes": self._error_strikes.get(key, ("", 0))[1],
            "knob_streak": self._knob_streaks.get(key, 0),
            "sealed_error": key in self._sealed_error,
            "sealed_knob": key in self._sealed_knob,
        }

    def check_edit_allowed(self, file_path: str | Path) -> dict:
        """Check whether further edits to `file_path` are permitted."""
        key = self._key(file_path)
        if key in self._sealed_error:
            sig, count = self._error_strikes.get(key, ("unknown", self.max_error_strikes))
            return {
                "allowed": False,
                "kind": "patch_loop_gate",
                "reason": (
                    f"File `{key}` hit {count} consecutive failures with `{sig}`. "
                    "Declare a first-principles root cause before patching again."
                ),
            }
        if key in self._sealed_knob:
            streak = self._knob_streaks.get(key, self.max_knob_streak)
            return {
                "allowed": False,
                "kind": "domain_local_optimum_gate",
                "reason": (
                    f"File `{key}` has {streak} consecutive knob-only edits. "
                    "Declare physical_invariant, subspace_audit, and orthogonal_escape to unlock."
                ),
            }
        return {"allowed": True, "kind": "ok", "reason": ""}

    def declare_root_cause(self, decl: RootCauseDeclaration) -> dict:
        """Validate a root-cause declaration and unlock ONLY its explicitly targeted files."""
        targets = {self._key(f) for f in decl.target_files if str(f).strip()}
        if not targets:
            return {"ok": False, "error": "target_files must list at least one file to unlock."}

        needs_domain = any(t in self._sealed_knob for t in targets)
        valid, msg = decl.validate(require_domain_fields=needs_domain)
        if not valid:
            return {"ok": False, "error": msg}

        unsealed_error: list[str] = []
        unsealed_knob: list[str] = []
        for t in sorted(targets):
            if t in self._sealed_error:
                self._sealed_error.remove(t)
                self._error_strikes.pop(t, None)
                unsealed_error.append(t)
            if t in self._sealed_knob:
                self._sealed_knob.remove(t)
                self._knob_streaks.pop(t, None)
                unsealed_knob.append(t)

        self.declarations.append(decl)
        return {
            "ok": True,
            "unsealed_error": unsealed_error,
            "unsealed_knob": unsealed_knob,
        }
