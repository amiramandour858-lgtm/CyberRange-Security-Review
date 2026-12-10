"""CyberRange security review agent.

AI-assisted review of GitHub pull requests against the CyberRange Flask
application. The agent only reads the repository: it never edits, commits,
or merges source code, and every finding stays in ``pending_review`` until a
human accepts or rejects it.
"""

__version__ = "1.0.0"
AGENT_NAME = "cyberrange-security-review-agent"
