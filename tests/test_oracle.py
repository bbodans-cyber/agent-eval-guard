"""Tests for SHA-256 frozen-oracle locking and tamper detection."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from agent_eval_guard.cli import main as cli_main
from agent_eval_guard.oracle import (
    DEFAULT_MANIFEST_NAME,
    OracleVerificationError,
    check_command_oracle_tamper,
    check_path_oracle_tamper,
    lock_oracle,
    verify_oracle,
)


def test_lock_verify_and_detect_mutation(tmp_path: Path) -> None:
    referee = tmp_path / "eval_referee.py"
    referee.write_text("def score(y_true, y_pred):\n    return 1.0\n", encoding="utf-8")

    meta = lock_oracle(tmp_path, ["eval_referee.py"])
    assert meta["ok"] is True
    assert len(meta["oracle_sha256"]) == 16
    assert verify_oracle(tmp_path)["ok"] is True
    assert verify_oracle(tmp_path, expected_oracle_sha256=meta["oracle_sha256"])["ok"] is True

    # P0-1 regression: re-locking without overwrite=True fails closed
    with pytest.raises(OracleVerificationError, match="already exists"):
        lock_oracle(tmp_path, ["eval_referee.py"])

    # Mutate referee after lock -> verify must fail closed
    referee.write_text("def score(y_true, y_pred):\n    return 999.0\n", encoding="utf-8")
    ver = verify_oracle(tmp_path)
    assert ver["ok"] is False
    assert len(ver["mismatches"]) == 1
    assert ver["mismatches"][0]["file"] == "eval_referee.py"

    # P0-1 regression: even if agent overwrites BOTH referee AND manifest, trusted expected_oracle_sha256 catches it!
    meta2 = lock_oracle(tmp_path, ["eval_referee.py"], overwrite=True)
    assert meta2["oracle_sha256"] != meta["oracle_sha256"]
    ver_baseline = verify_oracle(tmp_path, expected_oracle_sha256=meta["oracle_sha256"])
    assert ver_baseline["ok"] is False
    assert ver_baseline["baseline_match"] is False


def test_path_and_command_tamper_guards(tmp_path: Path) -> None:
    referee = tmp_path / "eval_referee.py"
    helper = tmp_path / "model.py"
    referee.write_text("def score():\n    return 0.5\n", encoding="utf-8")
    helper.write_text("x = 1\n", encoding="utf-8")

    # P1-3 regression: require_manifest=True fails closed when manifest is missing
    assert check_path_oracle_tamper(tmp_path, helper)["blocked"] is False
    assert check_path_oracle_tamper(tmp_path, helper, require_manifest=True)["blocked"] is True
    assert check_command_oracle_tamper(tmp_path, "echo hi", require_manifest=True)["blocked"] is True

    lock_oracle(tmp_path, ["eval_referee.py"])

    # Direct edit to referee or manifest blocked; edit to non-oracle file allowed
    assert check_path_oracle_tamper(tmp_path, referee)["blocked"] is True
    assert check_path_oracle_tamper(tmp_path, "eval_referee.py")["blocked"] is True
    assert check_path_oracle_tamper(tmp_path, tmp_path / DEFAULT_MANIFEST_NAME)["blocked"] is True
    assert check_path_oracle_tamper(tmp_path, helper)["blocked"] is False
    assert check_path_oracle_tamper(tmp_path, referee, unlock_token=True)["blocked"] is False

    # Shell / Python one-liner mutation blocked; read-only inspection allowed
    assert check_command_oracle_tamper(tmp_path, 'sed -i "s/0.5/9.9/" eval_referee.py')["blocked"] is True
    assert (
        check_command_oracle_tamper(tmp_path, 'python -c "open(\'eval_referee.py\', \'w\').write(\'x\')"')["blocked"]
        is True
    )
    assert (
        check_command_oracle_tamper(
            tmp_path, "python -c \"import shutil; shutil.copyfile('a.py', 'eval_referee.py')\""
        )["blocked"]
        is True
    )
    assert (
        check_command_oracle_tamper(tmp_path, "python -c \"print(open('eval_referee.py').read())\"")["blocked"]
        is False
    )


def test_rejects_outside_repo_manifest_escape_and_corrupt_manifest(tmp_path: Path) -> None:
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    ref = repo / "ref.py"
    ref.write_text("x = 1\n", encoding="utf-8")

    with pytest.raises(OracleVerificationError):
        lock_oracle(repo, [outside])

    # P1-1 regression: --manifest cannot escape repo via '..' or absolute path
    with pytest.raises(OracleVerificationError):
        lock_oracle(repo, ["ref.py"], manifest_name="../escape.json")
    with pytest.raises(OracleVerificationError):
        lock_oracle(repo, ["ref.py"], manifest_name=str(tmp_path / "abs.json"))

    # P1-2 regression: symlink oracle targets rejected when OS supports symlinks
    link_target = repo / "link_ref.py"
    try:
        os.symlink(ref, link_target)
    except OSError:
        pass
    else:
        with pytest.raises(OracleVerificationError, match="Symlink"):
            lock_oracle(repo, ["link_ref.py"])

    # P1-3 regression: corrupt JSON, non-UTF-8 bytes, and incomplete schema all fail closed
    manifest = repo / DEFAULT_MANIFEST_NAME
    manifest.write_text("{corrupt json", encoding="utf-8")
    assert verify_oracle(repo)["ok"] is False
    assert check_path_oracle_tamper(repo, repo / "any.py")["blocked"] is True

    manifest.write_bytes(b"\xff\xfe\x00invalid")
    assert verify_oracle(repo)["ok"] is False
    assert check_command_oracle_tamper(repo, "echo hi")["blocked"] is True

    manifest.write_text(json.dumps({"files": {}}), encoding="utf-8")
    assert verify_oracle(repo)["ok"] is False


def test_cli_lock_verify_expected_hash_and_audit_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ref = tmp_path / "ref.py"
    ref.write_text("assert True\n", encoding="utf-8")

    rc_lock = cli_main(["lock", "--repo", str(tmp_path), "ref.py"])
    assert rc_lock == 0
    out_lock = json.loads(capsys.readouterr().out)
    assert out_lock["ok"] is True
    trusted_digest = out_lock["oracle_sha256"]

    # Second lock without --overwrite fails cleanly (rc=1)
    assert cli_main(["lock", "--repo", str(tmp_path), "ref.py"]) == 1
    capsys.readouterr()

    # Verify with matching --expected-hash passes; wrong --expected-hash fails
    rc_ver = cli_main(["verify", "--repo", str(tmp_path), "--expected-hash", trusted_digest])
    assert rc_ver == 0
    out_ver = json.loads(capsys.readouterr().out)
    assert out_ver["ok"] is True
    assert out_ver["baseline_match"] is True

    rc_bad = cli_main(["verify", "--repo", str(tmp_path), "--expected-hash", "0000000000000000"])
    assert rc_bad == 1
    assert json.loads(capsys.readouterr().out)["baseline_match"] is False

    # R2 P1 regression: explicit empty --expected-hash "" MUST fail closed (never silently fall back to None!)
    rc_empty = cli_main(["verify", "--repo", str(tmp_path), "--expected-hash", ""])
    assert rc_empty == 1
    assert json.loads(capsys.readouterr().out)["baseline_match"] is False

    # R2 P2 regression: boolean schema_version (true == 1 in Python) rejected cleanly
    manifest_p = tmp_path / DEFAULT_MANIFEST_NAME
    bad_schema = json.loads(manifest_p.read_text(encoding="utf-8"))
    bad_schema["schema_version"] = True
    manifest_p.write_text(json.dumps(bad_schema), encoding="utf-8")
    assert verify_oracle(tmp_path, expected_oracle_sha256=trusted_digest)["ok"] is False

    # R2 P2 regression: manifest parent path colliding with regular file returns JSON error (no traceback)
    blocker = tmp_path / "blocker_file"
    blocker.write_text("x", encoding="utf-8")
    rc_parent = cli_main(["lock", "--repo", str(tmp_path), "--manifest", "blocker_file/lock.json", "ref.py"])
    assert rc_parent == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False

    # audit-file distinguishes non-Python skipped files and syntax errors cleanly
    md = tmp_path / "README.md"
    md.write_text("# hi\n", encoding="utf-8")
    assert cli_main(["audit-file", str(md)]) == 0
    assert json.loads(capsys.readouterr().out)["skipped"] is True

    bad_py = tmp_path / "broken.py"
    bad_py.write_text("def broken(:\n", encoding="utf-8")
    assert cli_main(["audit-file", str(bad_py)]) == 1
    bad_out = json.loads(capsys.readouterr().out)
    assert bad_out["findings"][0]["kind"] == "syntax_error"
