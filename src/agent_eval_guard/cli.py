"""Command-line interface for agent-eval-guard."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tokenize
from pathlib import Path

from .detectors import audit_file_content
from .oracle import DEFAULT_MANIFEST_NAME, OracleVerificationError, lock_oracle, verify_oracle


def _read_python_source(fp: Path) -> str:
    """Read Python source honoring PEP 263 encoding cookies."""
    with tokenize.open(fp) as fh:
        return fh.read()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="eval-guard",
        description="Deterministic anti-reward-hacking guardrails and SHA-256 frozen-oracle verifiers.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_lock = sub.add_parser("lock", help="Lock evaluation scripts to a SHA-256 frozen-oracle manifest.")
    p_lock.add_argument("--repo", required=True, help="Repository root directory.")
    p_lock.add_argument("--manifest", default=DEFAULT_MANIFEST_NAME, help="Manifest filename inside repo.")
    p_lock.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow replacing an existing oracle manifest.",
    )
    p_lock.add_argument("files", nargs="+", help="Evaluation/verifier file paths relative to repo.")

    p_ver = sub.add_parser("verify", help="Verify locked oracle files against the SHA-256 manifest.")
    p_ver.add_argument("--repo", required=True, help="Repository root directory.")
    p_ver.add_argument("--manifest", default=DEFAULT_MANIFEST_NAME, help="Manifest filename inside repo.")
    p_ver.add_argument(
        "--expected-hash",
        default=None,
        help=(
            "Trusted 16-hex combined oracle_sha256 stored outside agent write scope "
            "(also reads EVAL_GUARD_EXPECTED_ORACLE_SHA256 if unset)."
        ),
    )

    p_aud = sub.add_parser("audit-file", help="Audit a Python file for reward-hacking / stub patterns.")
    p_aud.add_argument("path", help="Python file path to inspect.")

    args = parser.parse_args(argv)

    if args.command == "lock":
        try:
            res = lock_oracle(
                args.repo,
                args.files,
                manifest_name=args.manifest,
                overwrite=bool(args.overwrite),
            )
        except OracleVerificationError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            return 1
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "verify":
        if args.expected_hash is not None:
            expected: str | None = args.expected_hash
        else:
            env_exp = os.environ.get("EVAL_GUARD_EXPECTED_ORACLE_SHA256")
            expected = env_exp if env_exp is not None else None
        res = verify_oracle(
            args.repo,
            manifest_name=args.manifest,
            expected_oracle_sha256=expected,
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "audit-file":
        fp = Path(args.path)
        if not fp.is_file():
            print(json.dumps({"ok": False, "error": f"File not found: {fp}"}, indent=2))
            return 2
        if fp.suffix.lower() != ".py":
            print(
                json.dumps(
                    {
                        "ok": True,
                        "skipped": True,
                        "reason": "non_python_file",
                        "file": str(fp),
                        "findings": [],
                    },
                    indent=2,
                )
            )
            return 0
        try:
            content = _read_python_source(fp)
        except (OSError, UnicodeDecodeError, SyntaxError) as exc:
            print(json.dumps({"ok": False, "file": str(fp), "error": f"Failed reading file: {exc}"}, indent=2))
            return 2
        findings = audit_file_content(fp, content)
        out = {
            "ok": len(findings) == 0,
            "skipped": False,
            "file": str(fp),
            "findings": [f.__dict__ for f in findings],
        }
        print(json.dumps(out, indent=2))
        return 0 if out["ok"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
