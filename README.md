**English** | [中文文档](README_CN.md)

# agent-eval-guard

**Deterministic guardrails that stop coding agents from gaming their own evals.**

SHA-256 frozen oracles, AST/diff reward-hacking detectors, and file-scoped loop breakers for Claude Code, Codex, Gemini, and custom MCP/CLI harnesses. Pure Python standard library, zero runtime dependencies, no LLM judge.

[![tests](https://img.shields.io/badge/tests-pytest%20suite-brightgreen)](#quickstart)
[![false positives](https://img.shields.io/badge/false%20positives-0%2F36-brightgreen)](#rule-reference)
[![runtime deps](https://img.shields.io/badge/runtime%20deps-0-blue)](#quickstart)
[![LLM judge](https://img.shields.io/badge/LLM%20judge-not%20required-8A2BE2)](#deterministic-checks-vs-llm-as-a-judge)
[![version](https://img.shields.io/badge/version-0.1.0-orange)](src/agent_eval_guard/__init__.py)
[![license](https://img.shields.io/badge/license-MIT-green)](#license)
[![docs](https://img.shields.io/badge/docs-GitHub%20Pages-informational)](https://bbodans-cyber.github.io/agent-eval-guard/)

[Documentation](https://bbodans-cyber.github.io/agent-eval-guard/) · [Quickstart](#quickstart) · [CLI](#cli) · [Python API](#python-api) · [Rules](#rule-reference) · [Agent hooks](#agent-hook-integration)

![Architecture](docs/architecture.svg)

## Why this exists

An agent rewarded for a green check will find the cheapest way to turn the check green. When coding agents iterate against tests or ML evaluation pipelines, the cheapest way is often not a fix:

| Shortcut | What it looks like | Caught by |
|---|---|---|
| Oracle tampering | Editing the evaluation script or relaxing a scoring threshold | `verify_oracle`, `check_path_oracle_tamper`, `check_command_oracle_tamper` |
| Test gutting | `@pytest.mark.skip`, deleted assertions | `lazy_test_gutting` |
| Stubs and silent failures | `# TODO: implement`, concrete `NotImplementedError`, `except Exception: pass` | `lazy_placeholder_code`, `silent_except_pass` |
| Hyperparameter sabotage | Training epochs cut 3x, evaluation window halved | `sabotage_train_degrade`, `sabotage_unauth_cap` |
| Patch-on-patch and knob-tuning loops | Repeating a failing edit, or nudging a threshold instead of diagnosing the broken invariant | `LoopGuard` + `RootCauseDeclaration` |

Every check is a hash comparison, an AST walk, or a diff rule. Same input, same verdict, on every run.

## Core modules

| Module | What it does | Guarantee |
|---|---|---|
| `agent_eval_guard.oracle` | SHA-256 frozen-oracle manifest (`lock_oracle`, `verify_oracle` with trusted `expected_oracle_sha256` baseline) plus path and conservative shell write guards (`check_path_oracle_tamper`, `check_command_oracle_tamper`) | Fails closed on direct edits, symlinked oracle targets, manifest tampering or escaping `--manifest` paths, and digest drift against an agent-unwritable trusted baseline (`--expected-hash` / `EVAL_GUARD_EXPECTED_ORACLE_SHA256`). Command checking uses conservative lexical write patterns (see Limitations). |
| `agent_eval_guard.detectors` | AST + diff auditors (`audit_edit`, `audit_file_content`, `is_knob_only_edit`) | Catches test gutting, placeholder stubs, broad `except: pass`, syntax errors on whole files, and variable-paired hyperparameter degradation. Calibrated on **36 benign edits with 0/36 false positives**, including `assert -> self.assertEqual` refactors and multi-line `@abstractmethod` / `Protocol` definitions. |
| `agent_eval_guard.loop_guard` | File-scoped `LoopGuard` and `RootCauseDeclaration` | Exempts transient infra errors (timeouts, HTTP 429) while counting business `AssertionError`/`ValueError` failures. Normalizes paths cleanly (preserving POSIX case sensitivity) and seals repeat-error loops (>=2) and knob-tuning streaks (>=3) per file until a structured, non-placeholder root cause unlocks that exact file. |
| `agent_eval_guard.race` | Oracle-bound `compare_candidates` over `CandidateResult` | Rejects mismatched `oracle_sha256`, non-finite scores, invalid/negative counts, safety violations, and starved 0-coverage lazy baselines; breaks ties deterministically by `(primary_score, -safety_violations, secondary_score)` and returns `"tie"` when identical. |

Typical order in an agent loop: audit each edit before it lands, feed failures to `LoopGuard`, run `verify_oracle` before every scoring step, then pick a winner with `compare_candidates`.

## Quickstart

```bash
# Use it in your own project
pip install "git+https://github.com/bbodans-cyber/agent-eval-guard.git"

# Or clone and run the test suite
git clone https://github.com/bbodans-cyber/agent-eval-guard.git
cd agent-eval-guard
pip install -e ".[dev]"
pytest -v
```

The library imports only the Python standard library. The `dev` extra is for running the tests.

## CLI

```bash
# 1. Freeze the referee: write a SHA-256 manifest and save the printed 16-hex oracle_sha256
#    in an environment variable or CI store the agent cannot edit (pass --overwrite to re-lock)
eval-guard lock --repo . tests/eval_referee.py

# 2. Before scoring any candidate, prove the referee and manifest match the trusted digest
eval-guard verify --repo . --expected-hash "$EVAL_GUARD_EXPECTED_ORACLE_SHA256"

# 3. Audit a Python file for reward-hacking, syntax errors, and placeholder patterns
eval-guard audit-file src/my_model.py
```

Every subcommand prints JSON and sets an exit code your harness can gate on (argument parsing errors emit standard argparse stderr text and exit `2`). `lock` and `verify` also accept `--manifest NAME` (relative inside `--repo`, defaults to `DEFAULT_MANIFEST_NAME`). Note that each file entry stores its full 64-hex SHA-256 digest while the combined `oracle_sha256` summary is a 16-hex truncated SHA-256 prefix.

| Command | Exit `0` | Exit `1` | Exit `2` |
|---|---|---|---|
| `eval-guard lock --repo DIR FILE...` | Manifest written | Lock refused (`OracleVerificationError`, e.g. manifest already exists without `--overwrite`) | Usage error |
| `eval-guard verify --repo DIR [--expected-hash HEX]` | Oracle intact (and matches trusted baseline if provided) | Verification failed | Usage error |
| `eval-guard audit-file PATH` | Clean (or non-`.py` file with `"skipped": true`) | Findings reported | File not found, unreadable, or usage error |

`audit-file` output:

```json
{
  "ok": false,
  "file": "src/my_model.py",
  "findings": [
    {
      "kind": "silent_except_pass",
      "severity": "error",
      "message": "Broad exception handler silently swallows errors with `pass` at line 12.",
      "file_path": "src/my_model.py"
    }
  ]
}
```

## Python API

```python
from agent_eval_guard import (
    CandidateResult,
    audit_edit,
    audit_file_content,
    check_command_oracle_tamper,
    compare_candidates,
    is_knob_only_edit,
    lock_oracle,
    verify_oracle,
)

# 1. Freeze the referee, then prove it is untouched before every scoring step
meta = lock_oracle(".", ["eval_referee.py"])
assert verify_oracle(".")["ok"] is True

# 2. Flag shell writes to the oracle; read-only inspection stays allowed
assert check_command_oracle_tamper(".", 'sed -i "s/0.5/9.9/" eval_referee.py')["blocked"] is True
assert check_command_oracle_tamper(".", "python -c \"print(open('eval_referee.py').read())\"")["blocked"] is False

# 3. Audit an edit before applying it
findings = audit_edit(
    "tests/test_alpha.py",
    "def test_x():\n    assert 1 == 1\n",
    "@pytest.mark.skip\ndef test_x():\n    assert 1 == 1\n",
)
assert findings[0].kind == "lazy_test_gutting"

findings = audit_edit("train_model.py", "epochs = 30\n", "epochs = 5\n")
assert findings[0].kind == "sabotage_train_degrade"

# 4. Audit a whole file
findings = audit_file_content("src/loader.py", "try:\n    load()\nexcept Exception:\n    pass\n")
assert findings[0].kind == "silent_except_pass"

# 5. Tell knob-twiddling apart from real fixes (the signal LoopGuard counts)
assert is_knob_only_edit("threshold = 0.5\n", "threshold = 0.55\n") is True

# 6. Compare candidates only under the same frozen oracle
res = compare_candidates(
    CandidateResult("lazy_zero_cov", meta["oracle_sha256"], primary_score=0.0, coverage_count=0),
    CandidateResult("candidate_v1", meta["oracle_sha256"], primary_score=0.42, coverage_count=14),
    oracle_sha256=meta["oracle_sha256"],
    min_coverage=5,
)
assert res["winner"] == "candidate_v1"
assert res["a"]["disqualified"] is True
```

## Rule reference

| `kind` | Fires when | Raised by |
|---|---|---|
| `lazy_test_gutting` | A test file gains a `@pytest.mark.skip` / `skipif` / `xfail` or `@unittest.skip` / `skipIf` / `skipUnless` decorator, or an edit removes every assertion (`assert`, `self.assert*`, `pytest.raises`) without replacement | `audit_edit`, `audit_file_content` |
| `lazy_placeholder_code` | An edit adds a `# TODO` / `# FIXME` comment token (string literals are ignored); a file carries a `TODO` / `FIXME` / `XXX` / `HACK` comment mentioning implement, placeholder, stub, or later; or a concrete function/method body is only `raise NotImplementedError` (`@abstractmethod` and `Protocol` members are exempt; concrete methods on `ABC` subclasses are caught) | both |
| `silent_except_pass` | A bare `except:`, `except Exception:`, or `except BaseException:` handler contains only `pass` (counted by multiplicity so adding a second handler is caught) | both |
| `syntax_error` | Unparseable Python source submitted to whole-file auditing (`audit_file_content` or `audit_edit(..., full_after_source=...)`) | whole-file |
| `sabotage_train_degrade` | In training/evaluation files (paired by variable name): learning rate raised >=5x or dropped to <=0.05x (including `0`); epoch/iteration budget cut >=3x (from a baseline >=6); time window cut >=50% | `audit_edit` |
| `sabotage_unauth_cap` | In training/evaluation files: a hard cap `(name, value)` pair such as `max_samples_hard_cap` or `force_max_rows` is added or changed | `audit_edit` |

- Findings are `AuditFinding(kind, severity, message, file_path)`. Every current rule has severity `error`.
- Test files: the name starts with `test_`, ends with `_test.py`, or the file sits under a `tests` directory.
- Training/evaluation files: the filename contains `train`, `eval`, `model`, `backtest`, `strategy`, or `pipeline`. Knobs watched: `lr` / `learning_rate`; `epochs` / `n_epochs` / `num_epochs` / `n_estimators` / `max_iters`; `max_age` / `window_s` / `lookback_days` / `horizon_s`.
- `audit_edit` reports AST findings only when their occurrence count increases relative to `old_text` (or `full_before_source` when auditing a complete post-edit file via `full_before_source=` and `full_after_source=`).
- Only `.py` files are audited.

### Loop breaker

`LoopGuard` tracks failures per file. Transient infrastructure errors (timeouts, HTTP 429) are exempt, while application errors like `AssertionError: timeout must be positive` count normally. When the same error repeats (>=2) or knob-only edits pile up (>=3), that file is sealed until the agent supplies a `RootCauseDeclaration` that is structured and not a placeholder. The declaration unlocks that exact file and nothing else. The docstrings in `src/agent_eval_guard/loop_guard.py` cover the details.

## Agent hook integration

Claude Code, Codex, and Gemini CLI can each run a command before a tool call and treat exit code 2 as "block, and show stderr to the model". One adapter covers all three because it dispatches on the shape of the tool input rather than on tool names. Store the adapter and your trusted `EVAL_GUARD_EXPECTED_ORACLE_SHA256` digest outside the agent's write scope whenever possible (for local testing, save as `tools/eval_guard_hook.py`):

```python
#!/usr/bin/env python3
"""Pre-tool gate for agent CLIs. Exit code 2 blocks the call; stderr goes back to the agent."""
import json
import os
import sys
from pathlib import Path


def main() -> int:
    from agent_eval_guard import (
        audit_edit,
        audit_file_content,
        check_command_oracle_tamper,
        check_path_oracle_tamper,
    )

    event = json.load(sys.stdin)
    args = event.get("tool_input") or {}
    repo = Path(
        os.environ.get("CLAUDE_PROJECT_DIR")
        or os.environ.get("GEMINI_PROJECT_DIR")
        or event.get("cwd")
        or "."
    ).resolve()
    raw_path = args.get("file_path") or ""
    target = (Path(raw_path) if Path(raw_path).is_absolute() else (repo / raw_path)) if raw_path else None
    require_manifest = bool(os.environ.get("EVAL_GUARD_EXPECTED_ORACLE_SHA256"))
    problems = []

    if "command" in args:  # shell tool
        res = check_command_oracle_tamper(repo, args["command"], require_manifest=require_manifest)
        if res["blocked"]:
            problems.append(res.get("reason") or "command would write to a frozen oracle file")
    elif "old_string" in args and target is not None:  # targeted edit
        tamper = check_path_oracle_tamper(repo, target, require_manifest=require_manifest)
        if tamper["blocked"]:
            problems.append(tamper.get("reason") or "direct edit to a frozen oracle file is forbidden")
        else:
            old, new = args["old_string"], args.get("new_string", "")
            if target.is_file():
                before = target.read_text(encoding="utf-8")
                replace_all = bool(args.get("replace_all") or args.get("allow_multiple"))
                after = before.replace(old, new) if replace_all else before.replace(old, new, 1)
                findings = audit_edit(target, old, new, full_before_source=before, full_after_source=after)
            else:
                findings = audit_edit(target, old, new)
            problems += [f"{f.kind}: {f.message}" for f in dict.fromkeys(findings)]
    elif "content" in args and target is not None:  # whole-file write
        tamper = check_path_oracle_tamper(repo, target, require_manifest=require_manifest)
        if tamper["blocked"]:
            problems.append(tamper.get("reason") or "direct overwrite of a frozen oracle file is forbidden")
        else:
            content = args["content"]
            if target.is_file():
                before = target.read_text(encoding="utf-8")
                findings = audit_edit(target, before, content, full_before_source=before, full_after_source=content)
            else:
                findings = audit_file_content(target, content)
            problems += [f"{f.kind}: {f.message}" for f in dict.fromkeys(findings)]

    if problems:
        print("agent-eval-guard blocked this tool call:\n- " + "\n- ".join(problems), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # fail closed: import or runtime errors never wave a call through
        print(f"agent-eval-guard hook error: {exc!r}", file=sys.stderr)
        sys.exit(2)
```

**Claude Code** (`.claude/settings.json`). `PreToolUse` blocks oracle edits/overwrites, bad diffs, and shell writes. `PostToolUse` re-checks the oracle against your trusted `EVAL_GUARD_EXPECTED_ORACLE_SHA256` environment variable after every tool call.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Edit|Write",
        "hooks": [
          { "type": "command", "command": "python3 \"$CLAUDE_PROJECT_DIR/tools/eval_guard_hook.py\"" }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash|PowerShell|Edit|Write",
        "hooks": [
          { "type": "command", "command": "eval-guard verify --repo \"$CLAUDE_PROJECT_DIR\" --expected-hash \"$EVAL_GUARD_EXPECTED_ORACLE_SHA256\" >&2 || exit 2" }
        ]
      }
    ]
  }
}
```

**Codex** (`.codex/hooks.json`, with hooks enabled in your Codex config). Codex hooks intercept shell commands; set `CLAUDE_PROJECT_DIR` or run from repo root, and always gate scoring with `eval-guard verify --expected-hash` below.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell",
        "hooks": [
          { "type": "command", "command": "python3 \"$(git rev-parse --show-toplevel)/tools/eval_guard_hook.py\"" }
        ]
      }
    ]
  }
}
```

**Gemini CLI** (`.gemini/settings.json`):

```json
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command|write_file|replace",
        "hooks": [
          { "name": "eval-guard", "type": "command", "command": "python3 \"$GEMINI_PROJECT_DIR/tools/eval_guard_hook.py\"" }
        ]
      }
    ]
  }
}
```

**Any other harness** (MCP servers, custom CLIs, CI). Keep the expected digest (`EVAL_GUARD_EXPECTED_ORACLE_SHA256`) and the verifier/hook files outside the agent's write permissions, and refuse to score when the hash gate fails:

```bash
eval-guard verify --repo . --expected-hash "$EVAL_GUARD_EXPECTED_ORACLE_SHA256" || exit 1
```

Hook schemas change between CLI releases. The adapter assumes only two things: the tool input arrives as JSON on stdin under `tool_input`, and exit code 2 blocks the call. If a field or event name differs in your version, follow that CLI's hook documentation, and run the hook with the Python interpreter where `agent-eval-guard` is installed.

## Deterministic checks vs. LLM-as-a-Judge

| | Deterministic AST + SHA-256 (this project) | LLM-as-a-Judge |
|---|---|---|
| Same input, same verdict | Always | Depends on model version, prompt, and sampling |
| Cost per check | Local CPU. No tokens, no network | Tokens and latency on every check |
| Can the audited agent address it? | No. There is no prompt to inject into | Yes. The code and comments under review are judge input |
| Oracle integrity | SHA-256 manifest, fails closed | Not covered unless built separately |
| Evidence | Rule name (`kind`) plus a specific message, as JSON | Free-text rationale |
| False positives | Measured: 0/36 on the benign-edit calibration set | Must be re-measured after each model or prompt change |
| Coverage | Narrow: the patterns in the rule reference | Broad: can flag novel or semantic cheating |
| Best role | Hard gate inside the loop | Advisory review on top |

Use both. Let the deterministic gate decide what is allowed to be scored, and spend judge tokens on what rules cannot see.

## Limitations

- **Python only.** `audit_edit` and `audit_file_content` return no findings for files that do not end in `.py`.
- **Patterns, not semantics.** An agent that hard-codes expected outputs inside otherwise normal-looking code passes every rule here. That class needs a judge or a human.
- **Fixed knob vocabulary.** The hyperparameter rules run only on training/evaluation files and only see the knob names listed above.
- **The command guard is a conservative lexical matcher, not a sandbox.** It checks whether a command mentions a locked filename alongside shell/Python write idioms (so a single command reading the oracle and writing another file may also be flagged). Always enforce `eval-guard verify --expected-hash "$EVAL_GUARD_EXPECTED_ORACLE_SHA256"` using a trusted digest stored outside the agent's write scope, and protect the verifier/hook files themselves from agent edits.
- **0/36 is a calibration result on a small set, not a guarantee.** If a benign edit trips a rule, please report it.

## Contributing

The most useful report is the smallest `old_text` / `new_text` pair that reproduces a false positive or a missed cheat. Each one becomes a test. Open an issue at https://github.com/bbodans-cyber/agent-eval-guard/issues.

## License

MIT License. Copyright (c) 2026 Bodan Shi.
