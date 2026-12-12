"""CWE metadata: names, STRIDE mapping, default impact and remediation.

STRIDE mapping is a lookup plus a reason sentence, and the reason is always
built from the concrete rule and the concrete code, never a bare letter. A
finding whose CWE is unknown gets an explicit "unmapped" answer instead of a
guess, so a reviewer can see the gap.
"""

from __future__ import annotations

from typing import Iterable

STRIDE_NAMES = {
    "S": "Spoofing",
    "T": "Tampering",
    "R": "Repudiation",
    "I": "Information disclosure",
    "D": "Denial of service",
    "E": "Elevation of privilege",
}


class CweInfo:
    __slots__ = ("name", "stride", "reason", "base_severity", "impact", "remediation")

    def __init__(self, name, stride, reason, base_severity, impact, remediation):
        self.name = name
        self.stride = stride
        self.reason = reason
        self.base_severity = base_severity
        self.impact = impact
        self.remediation = remediation


CWE_TABLE: dict[int, CweInfo] = {
    89: CweInfo(
        "SQL Injection",
        ["T", "E"],
        "User-controlled text is concatenated into SQL, so a request can change the query itself "
        "and run with the application's database privileges.",
        "high",
        "Read or modify any row in the database, including other users' password hashes, "
        "team membership and challenge flags.",
        "Build the query with bound parameters (`?` placeholders and a tuple of values). "
        "Never interpolate request data into SQL.",
    ),
    22: CweInfo(
        "Path Traversal",
        ["I", "T"],
        "A request-controlled path is joined to a base directory without normalisation, so `../` "
        "segments escape the intended folder and read arbitrary files.",
        "high",
        "Read files outside the upload folder (source, SQLite database, secrets) or overwrite "
        "files the web user can write.",
        "Resolve the joined path and reject it unless it is inside the intended directory; "
        "use `werkzeug.utils.secure_filename` for the name and `send_from_directory` for serving.",
    ),
    79: CweInfo(
        "Cross-Site Scripting",
        ["T", "I"],
        "Request data is rendered into HTML without escaping, so injected script runs in another "
        "user's browser session.",
        "high",
        "Steal session cookies, act as the victim inside CyberRange, or deface competition pages.",
        "Escape user data with Jinja autoescaping (`{{ value }}`) and never concatenate request "
        "data into markup that is later marked `|safe`.",
    ),
    798: CweInfo(
        "Use of Hard-coded Credentials",
        ["S", "E"],
        "A credential or signing key is stored in the repository, so anyone with read access can "
        "use it.",
        "medium",
        "Forge session cookies with a known SECRET_KEY, or authenticate to the third-party service "
        "the token belongs to.",
        "Load the value from the environment or a secret store and fail closed when it is missing. "
        "Rotate the exposed value.",
    ),
    259: CweInfo(
        "Hard-coded Password",
        ["S"],
        "A password literal appears in source, so it is shared by everyone with repository access.",
        "medium",
        "Authenticate as the account the password belongs to, or reuse it against other services.",
        "Remove the literal, load it from configuration, and rotate the credential.",
    ),
    78: CweInfo(
        "OS Command Injection",
        ["E", "T"],
        "A command string is built from data the application controls, so shell metacharacters in "
        "that data become part of the command.",
        "high",
        "Run arbitrary commands as the web user: read the database, pivot to other services on "
        "the host.",
        "Call the program with an argument list and `shell=False`; validate any value that must be "
        "interpolated.",
    ),
    639: CweInfo(
        "Insecure Direct Object Reference",
        ["I", "E"],
        "The route looks an object up by an id from the request and never checks that the caller "
        "owns it.",
        "medium",
        "Read or change other teams' submissions, notes and activity by changing the id.",
        "Scope every lookup by the session user or their team, and return 404 rather than 403 so "
        "ids cannot be enumerated.",
    ),
    352: CweInfo(
        "Cross-Site Request Forgery",
        ["T"],
        "A state-changing route accepts a plain form post with no anti-CSRF token.",
        "medium",
        "An attacker page can submit flags, join teams, or change a profile as the logged-in user.",
        "Add a per-session CSRF token to every state-changing form and verify it server side.",
    ),
    502: CweInfo(
        "Deserialization of Untrusted Data",
        ["T", "E"],
        "Untrusted bytes are deserialised with a format that can construct arbitrary objects.",
        "high",
        "Remote code execution in the Flask worker process.",
        "Use a safe format (JSON) or a loader with an allowlist of types.",
    ),
    95: CweInfo(
        "Code Injection",
        ["T", "E"],
        "Request data reaches an evaluation sink, so it is executed as code.",
        "high",
        "Run arbitrary Python in the application process.",
        "Remove the evaluation sink; use an explicit lookup table of allowed values.",
    ),
    327: CweInfo(
        "Use of a Broken or Risky Cryptographic Algorithm",
        ["I"],
        "A hash with known collisions or a fast, unsalted digest is used where a security property "
        "is claimed.",
        "low",
        "Forged integrity values or fast offline cracking of stored values.",
        "Use `hashlib.sha256`/`scrypt` for integrity and `werkzeug.security` helpers for passwords.",
    ),
    330: CweInfo(
        "Use of Insufficiently Random Values",
        ["S"],
        "A token that guards access is generated with a non-cryptographic random source.",
        "medium",
        "Predictable invite codes or reset tokens let an attacker join a team or take over an "
        "account.",
        "Generate secrets with `secrets.token_urlsafe()`.",
    ),
    601: CweInfo(
        "Open Redirect",
        ["S"],
        "A redirect target comes from the request, so the app can be used to send users to another "
        "site from a trusted link.",
        "low",
        "Phishing links that appear to originate from CyberRange.",
        "Allowlist redirect targets or use relative paths only.",
    ),
    400: CweInfo(
        "Uncontrolled Resource Consumption",
        ["D"],
        "Unbounded input is processed synchronously, so one request can exhaust worker capacity.",
        "low",
        "Denial of service for other players during a competition.",
        "Cap input size and request rate.",
    ),
    306: CweInfo(
        "Missing Authentication for Critical Function",
        ["E"],
        "A sensitive route has no authentication check, so it is reachable by anyone who can send "
        "a request.",
        "high",
        "Unprivileged access to management data or actions.",
        "Apply the existing `@login_required` / `@role_required` decorators to the route.",
    ),
    200: CweInfo(
        "Exposure of Sensitive Information",
        ["I"],
        "The response includes fields the caller should not receive.",
        "medium",
        "Disclosure of flag hashes, unpublished challenges or other users' data.",
        "Select only the columns the caller needs and serialise them explicitly.",
    ),
    489: CweInfo(
        "Debug Mode Enabled",
        ["I", "E"],
        "The application starts with the interactive debugger enabled, which exposes a traceback "
        "console on error.",
        "medium",
        "Remote code execution through the Werkzeug debugger PIN if the app is reachable.",
        "Run with `debug=False` and drive debug mode from the developer's own environment only.",
    ),
    1395: CweInfo(
        "Dependency on a Vulnerable Third-Party Component",
        ["E", "I"],
        "A component pinned in this PR has a published advisory, so the vulnerable code ships with "
        "the application.",
        "medium",
        "Depends on the advisory: from information disclosure up to remote code execution in the "
        "component's own code path.",
        "Upgrade to the fixed version listed in the advisory and re-run the review.",
    ),
    703: CweInfo(
        "Improper Check or Handling of Exceptional Conditions",
        ["R"],
        "A check is implemented with `assert`, which is stripped when Python runs with `-O`.",
        "low",
        "The check silently disappears in optimised deployments.",
        "Use an explicit `if ...: raise` guard.",
    ),
}

# Rule families that are not CWE-specific but still need a home.
FAMILY_DEFAULTS: dict[str, int] = {
    "subprocess-use": 78,
    "command-injection": 78,
    "sql-injection": 89,
    "path-traversal": 22,
    "xss": 79,
    "hardcoded-credentials": 798,
    "deserialization": 502,
    "code-injection": 95,
    "weak-hash": 327,
    "weak-random": 330,
    "open-redirect": 601,
    "idor": 639,
    "debug-mode": 489,
    "assert-use": 703,
    "csrf": 352,
    "dependency": 1395,
    "error-handling": 0,
    "ssrf": 918,
    "unmapped": 0,
}


def pick_cwe(cwes: Iterable[int], family: str) -> int:
    for cwe in cwes:
        if cwe in CWE_TABLE:
            return cwe
    for cwe in cwes:
        if cwe:
            return int(cwe)
    return FAMILY_DEFAULTS.get(family, 0)


def stride_for(cwe: int, family: str, context: dict) -> dict:
    """Return the STRIDE mapping plus the reasoning a reviewer can check."""
    info = CWE_TABLE.get(cwe)
    if info is None:
        return {
            "primary": None,
            "primary_name": "Unmapped",
            "secondary": [],
            "reasoning": (
                f"CWE-{cwe} is not in the agent's mapping table, so no STRIDE category is claimed. "
                "A reviewer must assign one before the finding is accepted."
            ),
            "confidence": "low",
            "mapped": False,
        }

    reasons = [info.reason]
    primary = info.stride[0]
    secondary = info.stride[1:]

    # Make the reason specific to what validation actually found.
    taint = context.get("taint", {})
    if taint.get("confirmed"):
        reasons.append(
            "Confirmed in the changed code: "
            + ", ".join(taint.get("sources", [])[:3])
            + " reach the flagged expression in the same function."
        )
    auth = context.get("auth", {})
    if auth.get("decorators"):
        reasons.append(
            "The enclosing route carries "
            + ", ".join(auth["decorators"])
            + ", so exploitation is limited to "
            + ("authenticated users" if "login_required" in auth["decorators"] else "the roles the guard allows")
            + "."
        )
    elif auth.get("is_route"):
        reasons.append("The enclosing route has no authentication decorator, so any visitor can reach it.")

    if family == "dependency":
        reasons = [
            "A dependency pinned in this PR has a published advisory, so the vulnerable code path "
            "is present in the deployed image.",
            "Exploitability depends on whether the vulnerable feature is used by CyberRange; "
            "a reviewer should confirm before accepting.",
        ]
        primary = "E"
        secondary = ["I"]
        if context.get("dependency_keywords"):
            reasons.append("Advisory keywords: " + ", ".join(context["dependency_keywords"][:4]) + ".")

    return {
        "primary": primary,
        "primary_name": STRIDE_NAMES.get(primary, "Unknown"),
        "secondary": secondary,
        "secondary_names": [STRIDE_NAMES[s] for s in secondary],
        "reasoning": " ".join(reasons),
        "confidence": "high" if taint.get("confirmed") or family == "dependency" else "medium",
        "mapped": True,
    }


def category_name(cwe: int, family: str) -> str:
    info = CWE_TABLE.get(cwe)
    if info:
        return f"CWE-{cwe} {info.name}"
    if cwe:
        return f"CWE-{cwe}"
    return f"Unmapped ({family})"


def impact_for(cwe: int) -> str:
    info = CWE_TABLE.get(cwe)
    if info:
        return info.impact
    return "Impact not established by the agent; a reviewer must assess it."


def remediation_for(cwe: int) -> str:
    info = CWE_TABLE.get(cwe)
    if info:
        return info.remediation
    return "No remediation template for this CWE; a reviewer must propose the fix."
