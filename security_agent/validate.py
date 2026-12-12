"""Contextual validation.

Scanners flag patterns. This module decides whether a pattern is a real problem
in this code: does request data actually reach the flagged expression, is the
route authenticated, is the file a test fixture, is the query already
parameterised. Every decision carries the evidence that produced it, so a
reviewer can disagree with a specific sentence instead of a black box.

It also holds one check that no off-the-shelf scanner performs for this app: an
authorisation check on changed routes, which catches object lookups that never
confirm the caller owns the object (IDOR).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from .diff import FileDiff
from .models import RawFinding
from .safety import RepoReader

REQUEST_SOURCE_RE = re.compile(r"request\.(args|form|values|json|files|get_json|data|view_args)")
ASSIGN_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*=\s*(.+)$")
ROUTE_PARAM_RE = re.compile(r"<(?:[a-zA-Z]+:)?([A-Za-z_]\w*)>")
TEST_FAMILIES = {"assert-use", "hardcoded-credentials", "subprocess-use", "error-handling"}
FIXTURE_HINTS = ("test", "example", "dummy", "placeholder", "sample", "fake", "demo")
OWNERSHIP_TOKENS = ("session[", "session.get", "current_user", "g.user", "user_id", "team_id", "captain_id")


@dataclass
class FunctionContext:
    path: str
    name: str = ""
    lineno: int = 0
    end_lineno: int = 0
    decorators: list[str] = field(default_factory=list)
    is_route: bool = False
    route_rule: str = ""
    route_params: list[str] = field(default_factory=list)
    body: list[str] = field(default_factory=list)

    @property
    def auth_decorators(self) -> list[str]:
        return [d for d in self.decorators if "login_required" in d or "role_required" in d]


@dataclass
class ValidationResult:
    decision: str  # actionable | needs_review | likely_false_positive
    reasons: list[str]
    signals: list[dict]
    taint: dict
    auth: dict
    function: dict
    file_kind: str

    def to_dict(self) -> dict:
        return {
            "decision": self.decision,
            "reasons": self.reasons,
            "signals": self.signals,
            "taint": self.taint,
            "authorization": self.auth,
            "function": self.function,
            "file_kind": self.file_kind,
        }


def file_kind(path: str) -> str:
    name = Path(path).name
    parts = Path(path).parts
    if "tests" in parts or "test" in parts or name.startswith("test_") or name == "conftest.py":
        return "test"
    if name.endswith("_test.py"):
        return "test"
    if parts and parts[0] in {"scripts", "tools", "migrations"}:
        return "script"
    return "source"


class ContextAnalyzer:
    """Caches parsed files so many findings in one file cost one parse."""

    def __init__(self, reader: RepoReader):
        self.reader = reader
        self._lines: dict[str, list[str]] = {}
        self._tree: dict[str, ast.AST | None] = {}
        self._functions: dict[str, list[FunctionContext]] = {}

    # ------------------------------------------------------------------ file access
    def lines(self, path: str) -> list[str]:
        if path not in self._lines:
            try:
                self._lines[path] = self.reader.read_lines(path)
            except FileNotFoundError:
                self._lines[path] = []
        return self._lines[path]

    def tree(self, path: str) -> ast.AST | None:
        if path not in self._tree:
            source = "\n".join(self.lines(path))
            try:
                self._tree[path] = ast.parse(source)
            except SyntaxError:
                self._tree[path] = None
        return self._tree[path]

    def functions(self, path: str) -> list[FunctionContext]:
        if path in self._functions:
            return self._functions[path]
        tree = self.tree(path)
        lines = self.lines(path)
        found: list[FunctionContext] = []
        if tree is not None:
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    ctx = FunctionContext(path=path, name=node.name, lineno=node.lineno,
                                          end_lineno=getattr(node, "end_lineno", node.lineno) or node.lineno)
                    ctx.decorators = [_decorator_text(d) for d in node.decorator_list]
                    for dec in ctx.decorators:
                        if ".route(" in dec or dec.startswith("route(") or ".get(" in dec or ".post(" in dec:
                            ctx.is_route = True
                            match = re.search(r"[\"']([^\"']+)[\"']", dec)
                            if match:
                                ctx.route_rule = match.group(1)
                                ctx.route_params = ROUTE_PARAM_RE.findall(ctx.route_rule)
                    ctx.body = lines[ctx.lineno - 1 : ctx.end_lineno]
                    found.append(ctx)
        self._functions[path] = found
        return found

    def function_at(self, path: str, line: int) -> FunctionContext | None:
        best = None
        for fn in self.functions(path):
            if fn.lineno <= line <= fn.end_lineno:
                if best is None or fn.lineno > best.lineno:
                    best = fn
        return best

    def snippet(self, path: str, line: int) -> str:
        lines = self.lines(path)
        if 1 <= line <= len(lines):
            return lines[line - 1].strip()
        return ""

    # ------------------------------------------------------------------ analysis
    def _taint(self, fn: FunctionContext | None, line: int) -> dict:
        """Does request data reach the flagged line?

        A small dependency graph over the enclosing function: names assigned
        from ``request.*`` are tainted, and taint spreads through assignments
        for a few hops. It is not a full dataflow engine, and the report says so
        by quoting the exact lines it followed.
        """
        if fn is None:
            return {"confirmed": False, "sources": [], "path": [], "note": "no enclosing function found"}
        tainted: dict[str, str] = {}
        deps: dict[str, set[str]] = {}
        for index, text in enumerate(fn.body, start=fn.lineno):
            if REQUEST_SOURCE_RE.search(text):
                match = ASSIGN_RE.match(text)
                if match:
                    tainted[match.group(1)] = f"line {index}: {text.strip()}"
            match = ASSIGN_RE.match(text)
            if match:
                name, rhs = match.group(1), match.group(2)
                referenced = set(re.findall(r"[A-Za-z_]\w*", rhs))
                deps.setdefault(name, set()).update(referenced)

        for _ in range(4):
            for name, referenced in deps.items():
                if name in tainted:
                    continue
                for ref in referenced:
                    if ref in tainted:
                        tainted[name] = f"line {index_of(fn, name)}: {name} derived from {ref}"
                        break

        flagged = self.snippet(fn.path, line)
        hit = [n for n in tainted if re.search(rf"\b{re.escape(n)}\b", flagged)]
        path_evidence = [tainted[n] for n in hit]
        return {
            "confirmed": bool(hit),
            "sources": list(tainted.values()),
            "path": path_evidence,
            "flagged_line": flagged,
            "note": "request data reaches the flagged expression" if hit else
                    "no request data found reaching the flagged expression in this function",
        }

    def _auth(self, fn: FunctionContext | None) -> dict:
        if fn is None:
            return {"is_route": False, "decorators": [], "route": "", "note": "no enclosing function"}
        return {
            "is_route": fn.is_route,
            "decorators": fn.auth_decorators,
            "route": fn.route_rule,
            "params": fn.route_params,
            "note": "route is guarded" if fn.auth_decorators else
                    ("route has no authentication decorator" if fn.is_route else "not a route handler"),
        }

    def validate(self, raw: RawFinding, *, corroborated: bool = False) -> ValidationResult:
        fn = self.function_at(raw.path, raw.line)
        kind = file_kind(raw.path)
        taint = self._taint(fn, raw.line)
        auth = self._auth(fn)
        snippet = raw.snippet or self.snippet(raw.path, raw.line)
        signals: list[dict] = []
        reasons: list[str] = []

        def add(kind_name: str, weight: int, detail: str) -> None:
            signals.append({"kind": kind_name, "weight": weight, "detail": detail})
            reasons.append(detail)

        # ---- evidence that a finding is real -------------------------------------
        if taint["confirmed"]:
            add("taint_confirmed", 2, "Request data reaches the flagged expression: "
                + "; ".join(taint["path"][:2]))
        if raw.rule_family == "command-injection" and "shell=True" in snippet:
            add("shell_true", 2, f"Line {raw.line} builds a shell command string and passes shell=True.")
        if raw.rule_family == "dependency":
            add("dependency_advisory", 1,
                f"{raw.metadata.get('package', 'package')} is pinned to "
                f"{raw.metadata.get('version', '?')} which has advisory {raw.rule_id}.")

        # ---- evidence that a finding is probably not real ------------------------
        if kind == "test" and raw.rule_family in TEST_FAMILIES:
            add("test_fixture", -3,
                f"{raw.path} is a test file; rule {raw.rule_id} fires on test scaffolding, not on "
                "production behaviour.")
        if raw.rule_family == "assert-use" and kind == "test":
            add("assert_in_test", -1, "`assert` is the normal way to assert in pytest.")
        if raw.rule_family == "subprocess-use":
            if "subprocess" == raw.metadata.get("test_name", "") or raw.rule_id == "B404":
                add("import_only", -2,
                    "B404 only reports that the subprocess module is imported; the risk lives on the "
                    "call site, which is reported separately.")
            if "shell=False" in snippet or re.search(r"subprocess\.\w+\(\[", snippet):
                add("fixed_argv", -3,
                    "The call passes a fixed argument list with shell disabled, so no shell "
                    "metacharacter can be injected.")
        if raw.rule_family == "hardcoded-credentials" and any(h in snippet.lower() for h in FIXTURE_HINTS):
            add("fixture_value", -2, "The literal looks like a test fixture rather than a live credential.")
        if raw.rule_family == "sql-injection" and re.search(r"execute\(\s*[\"'][^\"']*[?%]s?[^\"']*[\"']\s*,", snippet):
            add("parameterised", -4, "The query uses bound parameters, so request data cannot change it.")
        if raw.rule_family == "path-traversal" and ("secure_filename" in snippet or "basename" in snippet):
            add("sanitised_path", -4, "The path is passed through secure_filename/basename before use.")
        if raw.rule_family == "weak-hash" and "usedforsecurity=False" in snippet:
            add("non_security_hash", -2, "The digest is explicitly not used for a security property.")

        # ---- context that changes severity, not truth ---------------------------
        if auth["is_route"] and not auth["decorators"]:
            add("unauthenticated_route", 1,
                f"The enclosing route {auth['route'] or '(no rule)'} has no login_required or role_required "
                "decorator, so any visitor can reach it.")
        elif auth["decorators"]:
            add("authenticated_route", -1,
                f"The enclosing route carries {', '.join(auth['decorators'])}, which limits who can reach it.")

        score = sum(s["weight"] for s in signals)
        if score <= -2:
            decision = "likely_false_positive"
        elif score >= 1:
            decision = "actionable"
        else:
            decision = "needs_review"

        # A likely-false-positive call still gets a second look when two scanners
        # independently flagged the same line.
        if decision == "likely_false_positive" and corroborated and taint["confirmed"]:
            decision = "needs_review"
            reasons.append("Two scanners agree and request data reaches the line, so this needs a human "
                           "decision rather than an automatic false-positive call.")

        if not reasons:
            reasons.append("No context signal fired; the finding is reported as-is for a reviewer to judge.")

        return ValidationResult(
            decision=decision,
            reasons=reasons,
            signals=signals,
            taint=taint,
            auth=auth,
            function={
                "name": fn.name if fn else "",
                "line": fn.lineno if fn else 0,
                "decorators": fn.decorators if fn else [],
                "route": fn.route_rule if fn else "",
            },
            file_kind=kind,
        )

    # ------------------------------------------------------------------ built-in checks
    def authorization_findings(self, file_diffs: list[FileDiff]) -> list[RawFinding]:
        """Changed routes that look up an object by request id without an ownership check."""
        findings: list[RawFinding] = []
        for fd in file_diffs:
            if not fd.path.endswith(".py") or fd.status == "deleted":
                continue
            for fn in self.functions(fd.path):
                if not fn.is_route or not fn.route_params:
                    continue
                if not any(fn.lineno <= line <= fn.end_lineno for line in fd.added_lines):
                    continue
                body = "\n".join(fn.body)
                lookup_lines = [
                    (fn.lineno + offset, text)
                    for offset, text in enumerate(fn.body)
                    if re.search(r"(SELECT|UPDATE|DELETE)", text, re.IGNORECASE)
                    and any(re.search(rf"\b{p}\b", text) for p in fn.route_params)
                    and ("WHERE" in text.upper())
                ]
                if not lookup_lines:
                    continue
                guarded = any(token in body for token in OWNERSHIP_TOKENS)
                if guarded and "role_required" in ", ".join(fn.auth_decorators):
                    continue
                if guarded:
                    # session is used, but check whether it is used in the same
                    # query as the id lookup.
                    if any("session" in text for _, text in lookup_lines):
                        continue
                line, text = lookup_lines[0]
                findings.append(
                    RawFinding(
                        scanner="context-analysis",
                        rule_id="AUTHZ-OBJECT-OWNERSHIP",
                        rule_family="idor",
                        path=fd.path,
                        line=line,
                        end_line=line,
                        message=(
                            f"Route {fn.route_rule} looks up an object by "
                            f"{', '.join(fn.route_params)} and never checks that the caller owns it."
                        ),
                        scanner_severity="medium",
                        cwe=[639],
                        snippet=text.strip(),
                        metadata={"route": fn.route_rule, "function": fn.name},
                    )
                )
        return findings


def index_of(fn: FunctionContext, name: str) -> int:
    for offset, text in enumerate(fn.body):
        match = ASSIGN_RE.match(text)
        if match and match.group(1) == name:
            return fn.lineno + offset
    return fn.lineno


def _decorator_text(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:  # pragma: no cover - very old AST shapes
        return ""
