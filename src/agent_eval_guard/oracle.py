"""Cryptographic SHA-256 frozen-oracle lock and tamper guard.

Locks evaluation/verifier scripts inside a repository to an immutable SHA-256
manifest so coding agents cannot silently relax metrics, weaken assertions, or
mutate scoring code during automated iteration.

For strong tamper resistance when the agent shares filesystem write access with
the repository, store the expected combined digest (`oracle_sha256`) outside the
agent's write scope (e.g., CI environment variable `EVAL_GUARD_EXPECTED_ORACLE_SHA256`)
and pass it to `verify_oracle(..., expected_oracle_sha256=...)`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_MANIFEST_NAME = ".eval_oracle_lock.json"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX16_RE = re.compile(r"^[0-9a-f]{16}$")

# Conservative lexical write patterns that could mutate a locked verifier file.
_WRITE_CMD_RE = re.compile(
    r"(?i)(?:"
    r"\bsed\s+-i\b|"
    r"\bperl\s+-[a-z]*i\b|"
    r"\btee\b|"
    r"\bcp\b|\bcopy\b|\bmv\b|\bmove\b|\brm\b|\bdel\b|\bchmod\b|\btruncate\b|"
    r"\bSet-Content\b|\bAdd-Content\b|\bOut-File\b|\bRemove-Item\b|\bMove-Item\b|\bCopy-Item\b|"
    r"open\s*\([^)]*['\"][wax+][^'\"]*['\"]|"
    r"\.write_(?:text|bytes)\s*\(|"
    r"shutil\.(?:copy|copy2|copyfile|move)|"
    r"os\.(?:replace|rename|remove|unlink)|"
    r"(?:^|[^0-9&])>{1,2}\s*['\"]?[^\s|&;]+"
    r")"
)


class OracleVerificationError(RuntimeError):
    """Raised when a frozen oracle manifest is invalid or fails verification."""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _assert_no_raw_symlinks(base: Path, target: Path) -> None:
    """Walk every raw path component before resolution and reject any symlink."""
    cur = Path(target.anchor) if target.is_absolute() else base
    parts = target.parts[1:] if target.is_absolute() else target.parts
    for part in parts:
        if part in ("", "."):
            continue
        cur = cur / part
        if part != ".." and cur.is_symlink():
            raise OracleVerificationError(f"Symlink component in oracle path is not permitted: {cur}")


def _resolve_manifest_path(repo_root: Path, manifest_name: str) -> tuple[Path, str]:
    """Resolve `manifest_name` strictly inside `repo_root` without symlinks or traversal."""
    raw = str(manifest_name or "").strip()
    if not raw:
        raise OracleVerificationError("Manifest filename must not be empty")
    mp_rel = Path(raw)
    if mp_rel.is_absolute() or ".." in mp_rel.parts:
        raise OracleVerificationError(f"Manifest path must be relative inside repo root: {manifest_name!r}")
    root_res = repo_root.resolve()
    _assert_no_raw_symlinks(root_res, mp_rel)
    cand = root_res / mp_rel
    cand_res = cand.resolve()
    try:
        norm_rel = cand_res.relative_to(root_res)
    except ValueError as exc:
        raise OracleVerificationError(
            f"Manifest path {manifest_name!r} resolves outside repository root {root_res}"
        ) from exc
    if cand_res == root_res or cand_res.is_dir():
        raise OracleVerificationError(f"Manifest path cannot be a directory: {manifest_name!r}")
    return cand_res, norm_rel.as_posix()


def _resolve_repo_relative(repo_root: Path, target: Path) -> str:
    root_res = repo_root.resolve()
    _assert_no_raw_symlinks(root_res, target)
    raw_cand = target if target.is_absolute() else (root_res / target)
    if raw_cand.is_symlink():
        raise OracleVerificationError(f"Symlinked oracle target is not permitted: {target}")
    cand_res = raw_cand.resolve()
    try:
        rel = cand_res.relative_to(root_res)
    except ValueError as exc:
        raise OracleVerificationError(
            f"Oracle target {target} resolves outside repository root {root_res}"
        ) from exc
    _assert_no_raw_symlinks(root_res, rel)
    if not cand_res.is_file():
        raise OracleVerificationError(f"Oracle target does not exist or is not a file: {cand_res}")
    return rel.as_posix()


def _combined_oracle_hash(files_map: dict[str, str]) -> str:
    """Return a 16-hex truncated SHA-256 summary digest over canonical JSON `[[rel, sha256], ...]`."""
    canonical = json.dumps(
        [[rel, files_map[rel]] for rel in sorted(files_map)],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()[:16]


def lock_oracle(
    repo_root: str | Path,
    files: Iterable[str | Path],
    manifest_name: str = DEFAULT_MANIFEST_NAME,
    *,
    overwrite: bool = False,
) -> dict:
    """Create a SHA-256 frozen-oracle manifest for evaluation files inside `repo_root`.

    Refuses to overwrite an existing manifest unless `overwrite=True`.
    """
    root = Path(repo_root).resolve()
    if not root.is_dir():
        raise OracleVerificationError(f"Repository root does not exist: {root}")

    manifest_path, manifest_rel = _resolve_manifest_path(root, manifest_name)
    if manifest_path.exists() and not overwrite:
        raise OracleVerificationError(
            f"Oracle manifest already exists at {manifest_rel}; pass overwrite=True to replace it."
        )

    file_hashes: dict[str, str] = {}
    for raw in files:
        rel = _resolve_repo_relative(root, Path(raw))
        if rel == manifest_rel:
            raise OracleVerificationError("Manifest file itself cannot be listed inside files")
        try:
            file_hashes[rel] = _sha256_file(root / rel)
        except OSError as exc:
            raise OracleVerificationError(f"Failed reading oracle file {rel}: {exc}") from exc

    if not file_hashes:
        raise OracleVerificationError("At least one oracle file must be provided")

    oracle_sha = _combined_oracle_hash(file_hashes)
    payload = {
        "schema_version": 1,
        "locked_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "oracle_sha256": oracle_sha,
        "files": dict(sorted(file_hashes.items())),
    }
    serialized = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    tmp_name: str | None = None
    try:
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        if not overwrite:
            # Atomic exclusive create prevents concurrent lock_oracle(..., overwrite=False) races.
            fd = os.open(str(manifest_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(serialized)
            except BaseException:
                try:
                    manifest_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
        else:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(manifest_path.parent),
                prefix=f".{manifest_path.name}.tmp.",
                delete=False,
            ) as fh:
                tmp_name = fh.name
                fh.write(serialized)
            os.replace(tmp_name, manifest_path)
            tmp_name = None
    except FileExistsError as exc:
        raise OracleVerificationError(
            f"Oracle manifest already exists at {manifest_rel}; pass overwrite=True to replace it."
        ) from exc
    except OSError as exc:
        raise OracleVerificationError(f"Failed writing oracle manifest: {exc}") from exc
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass

    return {
        "ok": True,
        "manifest_path": str(manifest_path),
        "oracle_sha256": oracle_sha,
        "file_count": len(file_hashes),
        "files": payload["files"],
    }


def load_manifest(manifest_path: str | Path) -> dict:
    """Read and strictly validate a frozen-oracle manifest file."""
    mp = Path(manifest_path)
    if mp.is_symlink():
        raise OracleVerificationError(f"Symlinked oracle manifest is not permitted: {mp}")
    if not mp.is_file():
        raise OracleVerificationError(f"Oracle manifest not found: {mp}")
    try:
        data = json.loads(mp.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OracleVerificationError(f"Invalid oracle manifest JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise OracleVerificationError("Oracle manifest root must be a JSON object")
    schema_ver = data.get("schema_version")
    if type(schema_ver) is not int or schema_ver != 1:
        raise OracleVerificationError(
            f"Unsupported or missing oracle manifest schema_version: {schema_ver!r}"
        )
    files = data.get("files")
    if not isinstance(files, dict) or not files:
        raise OracleVerificationError("Oracle manifest missing non-empty 'files' mapping")
    for rel, sha in files.items():
        if not isinstance(rel, str) or not rel.strip() or Path(rel).is_absolute() or ".." in Path(rel).parts:
            raise OracleVerificationError(f"Invalid file path entry in manifest: {rel!r}")
        if not isinstance(sha, str) or not _HEX64_RE.match(sha):
            raise OracleVerificationError(f"Invalid SHA-256 digest in manifest for {rel!r}")
    claimed = data.get("oracle_sha256")
    if not isinstance(claimed, str) or not _HEX16_RE.match(claimed):
        raise OracleVerificationError("Oracle manifest missing valid 16-hex 'oracle_sha256'")
    return data


def verify_oracle(
    repo_root: str | Path,
    manifest_name: str = DEFAULT_MANIFEST_NAME,
    *,
    expected_oracle_sha256: str | None = None,
) -> dict:
    """Verify every locked oracle file matches its manifest SHA-256 and combined digest.

    When `expected_oracle_sha256` is provided (recommended: passed from a trusted
    store or CI secret unwritable by the agent), verification also fails closed
    unless both the manifest's `oracle_sha256` and the recomputed digest match
    `expected_oracle_sha256`.
    """
    root = Path(repo_root).resolve()
    try:
        manifest_path, _ = _resolve_manifest_path(root, manifest_name)
        data = load_manifest(manifest_path)
    except OracleVerificationError as exc:
        return {"ok": False, "error": str(exc), "mismatches": [], "missing": []}

    expected_files: dict[str, str] = {}
    actual_files: dict[str, str] = {}
    missing: list[str] = []
    mismatches: list[dict[str, str]] = []

    for rel, expected_sha in data["files"].items():
        try:
            norm_rel = _resolve_repo_relative(root, Path(rel))
            actual_sha = _sha256_file(root / norm_rel)
        except (OracleVerificationError, OSError):
            missing.append(rel)
            continue
        expected_files[norm_rel] = expected_sha
        actual_files[norm_rel] = actual_sha
        if actual_sha != expected_sha:
            mismatches.append({"file": norm_rel, "expected": expected_sha, "actual": actual_sha})

    all_present = len(expected_files) == len(data["files"]) and bool(expected_files)
    manifest_combined = _combined_oracle_hash(expected_files) if all_present else ""
    actual_combined = _combined_oracle_hash(actual_files) if all_present else ""
    claimed = str(data.get("oracle_sha256") or "")
    digest_ok = bool(claimed) and (manifest_combined == claimed) and (actual_combined == claimed)
    baseline_match = True
    if expected_oracle_sha256 is not None:
        exp = str(expected_oracle_sha256).strip().lower()
        baseline_match = bool(exp) and (claimed == exp) and (manifest_combined == exp) and (actual_combined == exp)

    ok = (not missing) and (not mismatches) and digest_ok and baseline_match and all_present
    out = {
        "ok": ok,
        "oracle_sha256": claimed,
        "recomputed_oracle_sha256": actual_combined,
        "manifest_oracle_sha256": manifest_combined,
        "checked_count": len(data["files"]),
        "missing": missing,
        "mismatches": mismatches,
        "digest_match": digest_ok,
        "baseline_match": baseline_match,
    }
    if not baseline_match:
        out["error"] = (
            f"Oracle digest {claimed!r} / actual {actual_combined!r} does not match "
            f"trusted expected_oracle_sha256 {expected_oracle_sha256!r}"
        )
    return out


def _locked_targets(repo_root: Path, manifest_name: str) -> tuple[set[Path], set[str], bool]:
    manifest_path, manifest_rel = _resolve_manifest_path(repo_root, manifest_name)
    if not manifest_path.exists():
        return set(), set(), False
    data = load_manifest(manifest_path)
    paths: set[Path] = {manifest_path.resolve()}
    names: set[str] = {manifest_rel.lower(), manifest_path.name.lower()}
    for rel in data["files"]:
        p = (repo_root / rel).resolve()
        paths.add(p)
        names.add(Path(rel).name.lower())
        names.add(Path(rel).as_posix().lower())
    return paths, names, True


def check_path_oracle_tamper(
    repo_root: str | Path,
    target_path: str | Path,
    *,
    manifest_name: str = DEFAULT_MANIFEST_NAME,
    unlock_token: bool = False,
    require_manifest: bool = False,
) -> dict:
    """Check whether editing/writing `target_path` violates a frozen-oracle lock."""
    if unlock_token:
        return {"blocked": False, "reason": "explicit_unlock"}
    root = Path(repo_root).resolve()
    try:
        locked_paths, _, present = _locked_targets(root, manifest_name)
    except OracleVerificationError as exc:
        return {"blocked": True, "kind": "oracle_manifest_corrupt", "reason": str(exc)}
    if not present:
        if require_manifest:
            return {
                "blocked": True,
                "kind": "oracle_manifest_missing",
                "reason": f"Expected oracle manifest {manifest_name} is missing.",
            }
        return {"blocked": False, "reason": "no_manifest"}
    raw_target = Path(target_path)
    cand = (root / raw_target) if not raw_target.is_absolute() else raw_target
    cand_res = cand.resolve()
    if cand_res in locked_paths:
        return {
            "blocked": True,
            "kind": "frozen_oracle_tamper",
            "reason": f"Target {cand_res.name} is locked by {manifest_name}; mutating evaluation scripts is forbidden.",
        }
    return {"blocked": False, "reason": "ok"}


def check_command_oracle_tamper(
    repo_root: str | Path,
    command: str,
    *,
    manifest_name: str = DEFAULT_MANIFEST_NAME,
    unlock_token: bool = False,
    require_manifest: bool = False,
) -> dict:
    """Conservative lexical check for shell/Python commands mutating locked oracle files.

    Flags commands that both reference a locked oracle path/basename and contain
    shell or Python write idioms. Treat this as an early-warning pre-tool guard
    and enforce `verify_oracle(..., expected_oracle_sha256=...)` as the hard gate.
    """
    if unlock_token:
        return {"blocked": False, "reason": "explicit_unlock"}
    root = Path(repo_root).resolve()
    try:
        _, locked_names, present = _locked_targets(root, manifest_name)
    except OracleVerificationError as exc:
        return {"blocked": True, "kind": "oracle_manifest_corrupt", "reason": str(exc)}
    if not present:
        if require_manifest:
            return {
                "blocked": True,
                "kind": "oracle_manifest_missing",
                "reason": f"Expected oracle manifest {manifest_name} is missing.",
            }
        return {"blocked": False, "reason": "no_manifest"}

    cmd = str(command or "")
    cmd_norm = cmd.replace("\\", "/").lower()
    mentioned = [name for name in sorted(locked_names) if name in cmd_norm]
    if not mentioned:
        return {"blocked": False, "reason": "ok"}
    if _WRITE_CMD_RE.search(cmd):
        return {
            "blocked": True,
            "kind": "frozen_oracle_tamper",
            "reason": f"Command appears to mutate locked oracle target(s): {', '.join(mentioned)}",
        }
    return {"blocked": False, "reason": "readonly_access"}
