from .base import ScanOutcome, Scanner
from .bandit_scanner import BanditScanner
from .pip_audit_scanner import PipAuditScanner
from .semgrep_scanner import SemgrepScanner

SCANNER_REGISTRY: dict[str, type[Scanner]] = {
    "bandit": BanditScanner,
    "semgrep": SemgrepScanner,
    "pip-audit": PipAuditScanner,
}

__all__ = [
    "SCANNER_REGISTRY",
    "ScanOutcome",
    "Scanner",
    "BanditScanner",
    "SemgrepScanner",
    "PipAuditScanner",
]
