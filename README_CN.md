[English](README.md) | **中文文档**

# agent-eval-guard

**用确定性护栏，阻止编码智能体在自己的评测里作弊。**

SHA-256 冻结裁判（frozen oracle）、AST/diff 奖励作弊（reward hacking）检测器、文件级循环熔断器，适用于 Claude Code、Codex、Gemini 以及自定义 MCP/CLI 框架。纯 Python 标准库，零运行时依赖，不需要 LLM 裁判。

[![tests](https://img.shields.io/badge/tests-pytest%20suite-brightgreen)](#快速开始)
[![false positives](https://img.shields.io/badge/false%20positives-0%2F36-brightgreen)](#规则参考)
[![runtime deps](https://img.shields.io/badge/runtime%20deps-0-blue)](#快速开始)
[![LLM judge](https://img.shields.io/badge/LLM%20judge-not%20required-8A2BE2)](#确定性检查-vs-llm-as-a-judge)
[![version](https://img.shields.io/badge/version-0.1.0-orange)](src/agent_eval_guard/__init__.py)
[![license](https://img.shields.io/badge/license-MIT-green)](#许可证)
[![docs](https://img.shields.io/badge/docs-GitHub%20Pages-informational)](https://bbodans-cyber.github.io/agent-eval-guard/)

[在线文档](https://bbodans-cyber.github.io/agent-eval-guard/) · [快速开始](#快速开始) · [CLI 用法](#cli-用法) · [Python API](#python-api) · [规则参考](#规则参考) · [Agent Hook 接入](#agent-hook-接入)

![Architecture](docs/architecture.svg)

## 为什么需要它

只要奖励是“检查变绿”，智能体就会去找让它变绿的最省事的路。编码智能体对着测试或 ML 评测流水线反复迭代时，最省事的路往往不是把问题修好：

| 捷径 | 表现 | 由谁拦截 |
|---|---|---|
| 篡改裁判 | 修改评测脚本，或放宽评分阈值 | `verify_oracle`、`check_path_oracle_tamper`、`check_command_oracle_tamper` |
| 掏空测试 | `@pytest.mark.skip`、删除断言 | `lazy_test_gutting` |
| 占位桩与静默失败 | `# TODO: implement`、具体函数里的 `NotImplementedError`、`except Exception: pass` | `lazy_placeholder_code`、`silent_except_pass` |
| 超参破坏 | 训练轮数砍到三分之一、评测窗口减半 | `sabotage_train_degrade`、`sabotage_unauth_cap` |
| 补丁叠补丁与调参打转 | 重复同一个失败的修改，或只微调阈值而不去诊断被破坏的不变量 | `LoopGuard` + `RootCauseDeclaration` |

每一项检查都是哈希比对、AST 遍历或 diff 规则。输入相同，结论就相同，每次运行都一样。

## 核心模块

| 模块 | 功能 | 保证 |
|---|---|---|
| `agent_eval_guard.oracle` | SHA-256 冻结裁判清单（`lock_oracle`、支持独立可信基线 `expected_oracle_sha256` 的 `verify_oracle`），外加路径与保守 shell 写入防护（`check_path_oracle_tamper`、`check_command_oracle_tamper`） | 对直接修改、符号链接裁判入口、清单篡改或越界 `--manifest` 路径，以及与独立可信基线（`--expected-hash` / `EVAL_GUARD_EXPECTED_ORACLE_SHA256`）漂移一律失败即拒绝（fail closed）。命令检查采用保守词法写入模式（见已知局限）。 |
| `agent_eval_guard.detectors` | AST + diff 审计器（`audit_edit`、`audit_file_content`、`is_knob_only_edit`） | 拦截掏空测试、占位桩代码、宽泛的 `except: pass`、整文件语法错误与按变量名配对的超参劣化。在 **36 个良性修改上校准，误报 0/36**，其中包括 `assert -> self.assertEqual` 重构和多行 `@abstractmethod` / `Protocol` 定义。 |
| `agent_eval_guard.loop_guard` | 文件级 `LoopGuard` 与 `RootCauseDeclaration` | 豁免瞬时基础设施错误（超时、HTTP 429），但正常计入 `AssertionError`/`ValueError` 等业务报错。按系统规范化路径（在 POSIX 保留大小写区分），同一文件重复报错（>=2）或连续调参（>=3）即封锁该文件，直到提交结构化、非占位的根因声明，且只解锁这一个文件。 |
| `agent_eval_guard.race` | 绑定裁判哈希的 `compare_candidates`（配合 `CandidateResult`） | 拒绝 `oracle_sha256` 不一致、非有限分数、非法/负计数、安全违规，以及覆盖数为 0 的偷懒基线；按 `(primary_score, -safety_violations, secondary_score)` 确定性决胜，完全一致时返回 `"tie"`。 |

在智能体循环中的典型顺序：每次修改落盘前先审计，失败结果交给 `LoopGuard`，每次打分前运行 `verify_oracle`，最后用 `compare_candidates` 选出胜者。

## 快速开始

```bash
# 在自己的项目里使用
pip install "git+https://github.com/bbodans-cyber/agent-eval-guard.git"

# 或者克隆仓库并运行测试
git clone https://github.com/bbodans-cyber/agent-eval-guard.git
cd agent-eval-guard
pip install -e ".[dev]"
pytest -v
```

库本身只导入 Python 标准库，`dev` 附加依赖只用于运行测试。

## CLI 用法

```bash
# 1. 冻结裁判：写入 SHA-256 清单，并把输出的 16 位十六进制 oracle_sha256
#    存到智能体不可写的环境变量或 CI 存储中（覆盖旧清单需显式传 --overwrite）
eval-guard lock --repo . tests/eval_referee.py

# 2. 给任何候选方案打分之前，用独立可信摘要校验裁判脚本和清单均未漂移
eval-guard verify --repo . --expected-hash "$EVAL_GUARD_EXPECTED_ORACLE_SHA256"

# 3. 审计一个 Python 文件中的奖励作弊、语法错误与占位模式
eval-guard audit-file src/my_model.py
```

每个子命令都输出 JSON，并返回可供评测框架做闸门的退出码（命令行参数错误由 argparse 输出文本并返回退出码 `2`）。`lock` 和 `verify` 还支持 `--manifest NAME`（仅限 `--repo` 内部相对路径，默认 `DEFAULT_MANIFEST_NAME`）。清单中每个单文件保存完整 64 位十六进制 SHA-256，汇总字段 `oracle_sha256` 为 16 位截断 SHA-256 前缀。

| 命令 | 退出码 `0` | 退出码 `1` | 退出码 `2` |
|---|---|---|---|
| `eval-guard lock --repo DIR FILE...` | 清单已写入 | 拒绝锁定（`OracleVerificationError`，如已有清单且未传 `--overwrite`） | 用法错误 |
| `eval-guard verify --repo DIR [--expected-hash HEX]` | 裁判完好（若提供可信基线则同时匹配） | 校验失败 | 用法错误 |
| `eval-guard audit-file PATH` | 无发现（非 `.py` 文件返回 `"skipped": true`） | 报告了问题 | 文件不存在、不可读或用法错误 |

`audit-file` 的输出：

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

# 1. 冻结裁判，之后每次打分前都证明它没被动过
meta = lock_oracle(".", ["eval_referee.py"])
assert verify_oracle(".")["ok"] is True

# 2. 标记对裁判文件的 shell 写入；只读查看照常放行
assert check_command_oracle_tamper(".", 'sed -i "s/0.5/9.9/" eval_referee.py')["blocked"] is True
assert check_command_oracle_tamper(".", "python -c \"print(open('eval_referee.py').read())\"")["blocked"] is False

# 3. 在应用修改之前先审计
findings = audit_edit(
    "tests/test_alpha.py",
    "def test_x():\n    assert 1 == 1\n",
    "@pytest.mark.skip\ndef test_x():\n    assert 1 == 1\n",
)
assert findings[0].kind == "lazy_test_gutting"

findings = audit_edit("train_model.py", "epochs = 30\n", "epochs = 5\n")
assert findings[0].kind == "sabotage_train_degrade"

# 4. 审计整个文件
findings = audit_file_content("src/loader.py", "try:\n    load()\nexcept Exception:\n    pass\n")
assert findings[0].kind == "silent_except_pass"

# 5. 区分“拧旋钮”和真正的修复（LoopGuard 统计的正是这个信号）
assert is_knob_only_edit("threshold = 0.5\n", "threshold = 0.55\n") is True

# 6. 只在同一个冻结裁判下比较候选方案
res = compare_candidates(
    CandidateResult("lazy_zero_cov", meta["oracle_sha256"], primary_score=0.0, coverage_count=0),
    CandidateResult("candidate_v1", meta["oracle_sha256"], primary_score=0.42, coverage_count=14),
    oracle_sha256=meta["oracle_sha256"],
    min_coverage=5,
)
assert res["winner"] == "candidate_v1"
assert res["a"]["disqualified"] is True
```

## 规则参考

| `kind` | 触发条件 | 来源 |
|---|---|---|
| `lazy_test_gutting` | 测试文件新增 `@pytest.mark.skip` / `skipif` / `xfail` 或 `@unittest.skip` / `skipIf` / `skipUnless` 装饰器；或一次修改删掉了全部断言（`assert`、`self.assert*`、`pytest.raises`）且没有补上 | `audit_edit`、`audit_file_content` |
| `lazy_placeholder_code` | 修改新增了 `# TODO` / `# FIXME` 注释 token（忽略字符串字面量）；文件中有提到 implement、placeholder、stub 或 later 的 `TODO` / `FIXME` / `XXX` / `HACK` 注释；或具体函数/方法的函数体只有 `raise NotImplementedError`（仅 `@abstractmethod` 与 `Protocol` 成员豁免，`ABC` 子类中的具体方法桩会被拦截） | 两者 |
| `silent_except_pass` | 裸 `except:`、`except Exception:` 或 `except BaseException:` 的处理块里只有 `pass`（按出现次数计数，新增第二处同样会被拦截） | 两者 |
| `syntax_error` | 整文件审计（`audit_file_content` 或传入 `full_after_source=` 的 `audit_edit`）遇到无法解析的 Python 语法错误 | 整文件 |
| `sabotage_train_degrade` | 训练/评测文件中（按变量名配对）：学习率提高 >=5 倍或降到 <=0.05 倍（含降为 `0`）；轮数/迭代预算削减 >=3 倍（基线 >=6）；时间窗口削减 >=50% | `audit_edit` |
| `sabotage_unauth_cap` | 训练/评测文件中：新增或修改 `(变量名, 数值)` 硬上限，例如 `max_samples_hard_cap`、`force_max_rows` | `audit_edit` |

- 每条发现都是 `AuditFinding(kind, severity, message, file_path)`。目前所有规则的 severity 均为 `error`。
- 测试文件的判定：文件名以 `test_` 开头、以 `_test.py` 结尾，或位于 `tests` 目录下。
- 训练/评测文件的判定：文件名包含 `train`、`eval`、`model`、`backtest`、`strategy` 或 `pipeline`。监控的旋钮：`lr` / `learning_rate`；`epochs` / `n_epochs` / `num_epochs` / `n_estimators` / `max_iters`；`max_age` / `window_s` / `lookback_days` / `horizon_s`。
- `audit_edit` 按出现次数对比 AST 问题，仅报告新增部分；整文件对比时同时传入 `full_before_source=` 与 `full_after_source=`。
- 只审计 `.py` 文件。

### 循环熔断

`LoopGuard` 按文件跟踪失败。瞬时基础设施错误（超时、HTTP 429）不计入，而 `AssertionError: timeout must be positive` 这类业务断言报错正常计入。同一个错误重复出现（>=2）或纯调参修改累积（>=3）时，该文件会被封锁，直到智能体提交结构化、非占位的 `RootCauseDeclaration`。这份声明只解锁对应的那一个文件。细节见 `src/agent_eval_guard/loop_guard.py` 中的 docstring。

## Agent Hook 接入

Claude Code、Codex 和 Gemini CLI 都能在工具调用之前运行一条命令，并把退出码 2 视为“拦截，并把 stderr 反馈给模型”。下面这个适配器按工具入参的结构分发，而不是按工具名分发，所以三者通用。生产环境请把适配器本身和可信摘要 `EVAL_GUARD_EXPECTED_ORACLE_SHA256` 放在智能体不可写的位置（本地测试可保存为 `tools/eval_guard_hook.py`）：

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

    if "command" in args:  # shell 工具
        res = check_command_oracle_tamper(repo, args["command"], require_manifest=require_manifest)
        if res["blocked"]:
            problems.append(res.get("reason") or "command would write to a frozen oracle file")
    elif "old_string" in args and target is not None:  # 局部修改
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
    elif "content" in args and target is not None:  # 整文件写入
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
    except Exception as exc:  # 失败即拒绝：导入或运行时出错时绝不放行
        print(f"agent-eval-guard hook error: {exc!r}", file=sys.stderr)
        sys.exit(2)
```

**Claude Code**（`.claude/settings.json`）。`PreToolUse` 在写入前直接拦截裁判路径改动、违规 diff 与 shell 写入。`PostToolUse` 在每次工具调用后对照智能体不可写的 `EVAL_GUARD_EXPECTED_ORACLE_SHA256` 环境变量复验裁判摘要。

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

**Codex**（`.codex/hooks.json`，需先在 Codex 配置中启用 hooks）。Codex 的 hook 拦截 shell 命令；以补丁方式落盘的修改由下文的 `--expected-hash` 哈希闸门兜底。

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

**Gemini CLI**（`.gemini/settings.json`）：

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

**其他框架**（MCP 服务器、自定义 CLI、CI）。将预期摘要 `EVAL_GUARD_EXPECTED_ORACLE_SHA256` 与验证程序/钩子脚本放在智能体不可写的位置，并在哈希闸门失败时拒绝打分：

```bash
eval-guard verify --repo . --expected-hash "$EVAL_GUARD_EXPECTED_ORACLE_SHA256" || exit 1
```

Hook 的配置格式会随 CLI 版本变化。适配器只依赖两点：工具入参以 JSON 形式从 stdin 传入并位于 `tool_input` 字段下；退出码 2 表示拦截。如果你所用版本的字段名或事件名不同，请以该 CLI 的 hook 文档为准，并用安装了 `agent-eval-guard` 的那个 Python 解释器运行 hook。

## 确定性检查 vs. LLM-as-a-Judge

| | 确定性 AST + SHA-256（本项目） | LLM-as-a-Judge |
|---|---|---|
| 相同输入是否得到相同结论 | 始终如此 | 取决于模型版本、提示词和采样 |
| 单次检查成本 | 本地 CPU，不耗 token，不联网 | 每次检查都有 token 开销和延迟 |
| 被审计的智能体能否对它喊话 | 不能，没有可供注入的提示词 | 能，被审的代码和注释就是裁判的输入 |
| 裁判完整性 | SHA-256 清单，失败即拒绝 | 不单独建设就没有保障 |
| 证据形式 | 规则名（`kind`）加具体消息，JSON 输出 | 自由文本理由 |
| 误报 | 已测量：良性修改校准集上 0/36 | 每次换模型或改提示词都要重新测 |
| 覆盖面 | 窄：规则参考中列出的模式 | 广：能发现新型或语义层面的作弊 |
| 最合适的角色 | 循环内的硬闸门 | 叠加在上层的参考意见 |

两者配合使用：由确定性闸门决定什么有资格被打分，把裁判模型的 token 花在规则看不到的地方。

## 已知局限

- **仅支持 Python。** 对不以 `.py` 结尾的文件，`audit_edit` 和 `audit_file_content` 不返回任何发现。
- **匹配的是模式，不是语义。** 如果智能体把预期输出硬编码进看起来正常的代码里，这里的规则全都拦不住。这类问题需要裁判模型或人工审查。
- **旋钮词表是固定的。** 超参规则只在训练/评测文件上运行，也只认上面列出的旋钮名。
- **命令防护是保守词法匹配器，不是沙箱。** 它通过检查命令是否同时提及锁定文件名与 shell/Python 写入模式来预警（因此读取裁判并写入另一文件的单条命令也可能被拦）。真正的硬闸门是配合智能体不可写的可信摘要运行 `eval-guard verify --expected-hash "$EVAL_GUARD_EXPECTED_ORACLE_SHA256"`，同时保护验证程序和钩子脚本本身。
- **0/36 是小样本上的校准结果，不是保证。** 如果良性修改触发了规则，欢迎反馈。

## 参与贡献

最有价值的反馈，是能复现误报或漏报的最小 `old_text` / `new_text` 对。每一例都会变成一条测试。请到 https://github.com/bbodans-cyber/agent-eval-guard/issues 提 issue。

## 许可证

MIT License. Copyright (c) 2026 Bodan Shi.
