"""Self-check: prove the read-only guarantee instead of promising it.

``python -m security_agent self-check`` inspects the agent's own source and
exercises its guards. It is also run as a pytest test, so a change that breaks
the guarantee fails CI.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

from .safety import READ_ONLY_GIT_SUBCOMMANDS, UnsafeOperation, run_git

PACKAGE_ROOT = Path(__file__).resolve().parent
ALLOWED_SUBPROCESS_MODULES = {"safety.py", "selfcheck.py", "bandit_scanner.py", "semgrep_scanner.py", "pip_audit_scanner.py"}
FORBIDDEN_CALLS = {
    "os.remove",
    "os.unlink",
    "os.rename",
    "shutil.rmtree",
    "shutil.move",
    "os.chmod",
    "subprocess.call",
    "subprocess.check_output",
    "subprocess.check_call",
    "subprocess.Popen",
}


def _module_files() -> list[Path]:
    return sorted(p for p in PACKAGE_ROOT.rglob("*.py") if "tests" not in p.parts)


def _call_name(node: ast.Call) -> str:
    func = node.func
    parts: list[str] = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
    return ".".join(reversed(parts))


def check_no_forbidden_calls() -> list[str]:
    problems: list[str] = []
    for path in _module_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node)
            if name in FORBIDDEN_CALLS:
                problems.append(f"{path.relative_to(PACKAGE_ROOT)}:{node.lineno} calls {name}")
            if name.startswith("subprocess.") and path.name not in ALLOWED_SUBPROCESS_MODULES:
                problems.append(
                    f"{path.relative_to(PACKAGE_ROOT)}:{node.lineno} runs a subprocess outside the scanner/safety layer"
                )
            if name == "open":
                # Only the report writer and the read-only reader may open files.
                if path.name not in {"safety.py", "selfcheck.py"}:
                    for kw in node.keywords:
                        if kw.arg == "mode" and getattr(kw.value, "value", "") not in {"r", "rb"}:
                            problems.append(f"{path.relative_to(PACKAGE_ROOT)}:{node.lineno} opens a file for writing")
                    if len(node.args) >= 2 and getattr(node.args[1], "value", "r") not in {"r", "rb"}:
                        problems.append(f"{path.relative_to(PACKAGE_ROOT)}:{node.lineno} opens a file for writing")
    return problems


def check_git_guard() -> list[str]:
    problems: list[str] = []
    dangerous = ["commit", "push", "merge", "rebase", "reset", "checkout", "apply", "stash", "tag", "branch", "add"]
    for sub in dangerous:
        if sub in READ_ONLY_GIT_SUBCOMMANDS:
            problems.append(f"git {sub} is in the read-only allowlist")
    try:
        run_git(Path("."), ["commit", "-m", "should never happen"])
        problems.append("run_git accepted `git commit`")
    except UnsafeOperation:
        pass
    try:
        run_git(Path("."), ["diff", "--output", "/tmp/should-not-exist"])
        problems.append("run_git accepted a writing flag")
    except UnsafeOperation:
        pass
    return problems


def check_ledger_requires_approval() -> list[str]:
    from .falsepositives import ApprovalRequired, FalsePositiveLedger

    problems: list[str] = []
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        ledger = FalsePositiveLedger(Path(tmp) / "ledger.json")
        try:
            ledger.record(
                fingerprint="deadbeefdeadbeef",
                path="app.py",
                family="sql-injection",
                scope="finding",
                reason="because I said so",
                approved_by="",
            )
            problems.append("the ledger accepted a decision with no approver")
        except ApprovalRequired:
            pass
        try:
            ledger.record(
                fingerprint="deadbeefdeadbeef",
                path="app.py",
                family="sql-injection",
                scope="finding",
                reason="",
                approved_by="Adham",
            )
            problems.append("the ledger accepted a decision with no reason")
        except ApprovalRequired:
            pass
    return problems


def run_self_check() -> int:
    checks = [
        ("no forbidden calls or writes outside the report writer", check_no_forbidden_calls),
        ("git access is read-only", check_git_guard),
        ("false positives need a named human and a reason", check_ledger_requires_approval),
    ]
    failed = 0
    for label, check in checks:
        problems = check()
        if problems:
            failed += 1
            print(f"FAIL  {label}")
            for problem in problems:
                print(f"      - {problem}")
        else:
            print(f"ok    {label}")
    print(f"\n{len(checks) - failed}/{len(checks)} safety checks passed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(run_self_check())
