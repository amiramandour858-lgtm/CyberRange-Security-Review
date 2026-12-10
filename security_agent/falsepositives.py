"""The false-positive ledger.

A decision that a finding is a false positive is a human decision. The agent
never writes one itself: the ledger is only appended through ``record-fp``,
which refuses to run without a named approver, a reason, and a scope. Entries
are scoped (one finding, one file, or a glob), can expire, and stay visible in
the report even when they suppress something, so a decision cannot hide a
finding from the person auditing it.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from fnmatch import fnmatch
from pathlib import Path

SCOPES = ("finding", "file", "glob")


class ApprovalRequired(RuntimeError):
    """Raised when a false-positive decision lacks a human approval."""


@dataclass
class Decision:
    fingerprint: str
    path: str
    family: str
    scope: str
    reason: str
    approved_by: str
    approved_at: str
    ticket: str = ""
    expires_at: str = ""
    rule_ids: list[str] = field(default_factory=list)
    finding_id_at_decision: str = ""

    def expired(self, today: date | None = None) -> bool:
        if not self.expires_at:
            return False
        today = today or date.today()
        try:
            return date.fromisoformat(self.expires_at) < today
        except ValueError:
            return False


class FalsePositiveLedger:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.decisions: list[Decision] = []
        self.load_errors: list[str] = []
        self.load()

    def load(self) -> None:
        if not self.path.exists():
            self.decisions = []
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            self.load_errors.append(f"ledger {self.path} is not valid JSON: {exc}")
            self.decisions = []
            return
        for entry in data.get("entries", []):
            try:
                self.decisions.append(Decision(**entry))
            except TypeError as exc:
                self.load_errors.append(f"ledger entry skipped: {exc}")

    def match(self, fingerprint: str, path: str, family: str, rule_ids: list[str]) -> tuple[Decision | None, str]:
        """Return the decision that covers a finding, plus how it matched."""
        for decision in self.decisions:
            if decision.expired():
                continue
            if decision.scope == "finding" and decision.fingerprint == fingerprint:
                return decision, "exact finding fingerprint"
            if decision.scope == "file" and decision.path == path:
                if not decision.family or decision.family == family:
                    return decision, f"file scope ({path})"
            if decision.scope == "glob" and fnmatch(path, decision.path):
                if not decision.family or decision.family == family:
                    return decision, f"path glob ({decision.path})"
        return None, ""

    def record(
        self,
        *,
        fingerprint: str,
        path: str,
        family: str,
        scope: str,
        reason: str,
        approved_by: str,
        ticket: str = "",
        expires_at: str = "",
        rule_ids: list[str] | None = None,
        finding_id: str = "",
    ) -> Decision:
        if scope not in SCOPES:
            raise ApprovalRequired(f"scope must be one of {SCOPES}")
        if not approved_by or len(approved_by.strip()) < 2:
            raise ApprovalRequired("a false-positive decision needs the name of the human who approved it")
        if not reason or len(reason.strip()) < 10:
            raise ApprovalRequired("a false-positive decision needs a reason a reviewer can audit")
        if scope in {"file", "glob"} and not family:
            raise ApprovalRequired("file and glob scopes must name the rule family they cover")
        if expires_at:
            date.fromisoformat(expires_at)  # validate format early

        decision = Decision(
            fingerprint=fingerprint,
            path=path,
            family=family,
            scope=scope,
            reason=reason.strip(),
            approved_by=approved_by.strip(),
            approved_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            ticket=ticket,
            expires_at=expires_at,
            rule_ids=rule_ids or [],
            finding_id_at_decision=finding_id,
        )
        self.decisions = [d for d in self.decisions if d.fingerprint != fingerprint or d.scope != scope]
        self.decisions.append(decision)
        self.save()
        return decision

    def save(self) -> None:
        payload = {
            "version": 1,
            "description": (
                "Human-approved false-positive decisions for the CyberRange security review agent. "
                "Entries are written only by `python -m security_agent record-fp`, which requires "
                "--approved-by and --reason. The agent never adds one on its own."
            ),
            "entries": [asdict(d) for d in self.decisions],
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    def active(self) -> list[Decision]:
        return [d for d in self.decisions if not d.expired()]

    def expired(self) -> list[Decision]:
        return [d for d in self.decisions if d.expired()]
