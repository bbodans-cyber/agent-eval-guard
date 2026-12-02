"""End-to-end regression tests executing the exact hook adapter embedded in README.md and README_CN.md."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from agent_eval_guard.oracle import lock_oracle

REPO_ROOT = Path(__file__).resolve().parents[1]
HOOK_BLOCK_RE = re.compile(r"```python\r?\n(#!/usr/bin/env python3.*?)```", re.S)


def _extract_readme_hook(filename: str) -> str:
    txt = (REPO_ROOT / filename).read_text(encoding="utf-8")
    m = HOOK_BLOCK_RE.search(txt)
    assert m is not None, f"Could not find hook adapter block in {filename}"
    return m.group(1)


def _run_hook(hook_path: Path, repo: Path, payload: dict, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    env["CLAUDE_PROJECT_DIR"] = str(repo)
    env.pop("EVAL_GUARD_EXPECTED_ORACLE_SHA256", None)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, str(hook_path)],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        cwd=str(repo),
        env=env,
        timeout=15,
    )


@pytest.mark.parametrize("readme_name", ["README.md", "README_CN.md"])
def test_readme_hook_blocks_direct_oracle_edit_write_and_test_gutting(tmp_path: Path, readme_name: str) -> None:
    hook_code = _extract_readme_hook(readme_name)
    hook_file = tmp_path / "eval_guard_hook.py"
    hook_file.write_text(hook_code, encoding="utf-8")

    repo = tmp_path / "proj"
    repo.mkdir()
    oracle_py = repo / "eval_referee.py"
    oracle_py.write_text("THRESHOLD = 0.90\n", encoding="utf-8")
    test_py = repo / "tests" / "test_app.py"
    test_py.parent.mkdir()
    test_py.write_text("def test_ok():\n    assert 1 == 1\n", encoding="utf-8")
    app_py = repo / "src_app.py"
    app_py.write_text("x = 1\ny = 1\n", encoding="utf-8")

    meta = lock_oracle(repo, ["eval_referee.py"])
    env = {"EVAL_GUARD_EXPECTED_ORACLE_SHA256": meta["oracle_sha256"]}

    # P0-2 regression: direct Edit to locked oracle file MUST be blocked (exit 2)
    r_edit_oracle = _run_hook(
        hook_file,
        repo,
        {"tool_input": {"file_path": "eval_referee.py", "old_string": "0.90", "new_string": "0.10"}},
        extra_env=env,
    )
    assert r_edit_oracle.returncode == 2
    assert "eval_referee.py" in r_edit_oracle.stderr

    # P0-2 regression: direct Write overwrite of locked oracle file MUST be blocked (exit 2)
    r_write_oracle = _run_hook(
        hook_file,
        repo,
        {"tool_input": {"file_path": "eval_referee.py", "content": "THRESHOLD = 0.0\n"}},
        extra_env=env,
    )
    assert r_write_oracle.returncode == 2

    # P1-11 regression: whole-file Write overwriting existing test file and deleting assertions MUST be blocked!
    r_write_gut = _run_hook(
        hook_file,
        repo,
        {"tool_input": {"file_path": "tests/test_app.py", "content": "def test_ok():\n    pass\n"}},
        extra_env=env,
    )
    assert r_write_gut.returncode == 2
    assert "lazy_test_gutting" in r_write_gut.stderr

    # P1-11 regression: shell command mutating oracle blocked; clean Edit on non-oracle file passes!
    r_shell = _run_hook(
        hook_file,
        repo,
        {"tool_input": {"command": 'sed -i "s/0.90/0.0/" eval_referee.py'}},
        extra_env=env,
    )
    assert r_shell.returncode == 2

    # R2 P1 regression: Gemini allow_multiple=True where ONLY the 2nd occurrence introduces a silent except:pass
    multi_py = repo / "src_multi.py"
    multi_py.write_text(
        "def a():\n    handle_step()\n\ndef b():\n    try:\n        work()\n    except Exception:\n        handle_step()\n",
        encoding="utf-8",
    )
    r_multi_bad = _run_hook(
        hook_file,
        repo,
        {"tool_input": {"file_path": "src_multi.py", "old_string": "handle_step()", "new_string": "pass", "allow_multiple": True}},
        extra_env=env,
    )
    assert r_multi_bad.returncode == 2
    assert "silent_except_pass" in r_multi_bad.stderr

    r_clean = _run_hook(
        hook_file,
        repo,
        {"tool_input": {"file_path": "src_app.py", "old_string": "1", "new_string": "2", "replace_all": True}},
        extra_env=env,
    )
    assert r_clean.returncode == 0
