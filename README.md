# CyberRange – Product Security Review

## Project Overview

CyberRange is a Flask-based Capture The Flag (CTF) competition
platform developed for the Secure Software Development course.

The project focuses on identifying, validating, prioritizing,
and remediating security vulnerabilities throughout the
software development lifecycle.

The project also includes an automated security review agent
that assists human reviewers during GitHub Pull Requests.

> Educational project. Run locally only.
> Do not deploy this application in a production environment.

## Team Members

- Amira Mohamed
- Demiana Ibrahim
- Mazen Ahmad
- Youssef Mohamed
- Adham Mohamed

## Project Objectives

- Perform manual secure code review.
- Identify and validate security vulnerabilities.
- Apply STRIDE threat modeling.
- Implement security fixes using separate Git branches.
- Develop regression tests.
- Integrate automated testing using GitHub Actions.
- Implement a security review agent.
- Maintain human oversight and approval.

## Technologies

- Python
- Flask
- SQLite
- Git and GitHub
- GitHub Actions
- Pytest
- Bandit
- Semgrep
- pip-audit

## Repository Structure

| File or Directory | Description |
|---|---|
| app.py | Main Flask application |
| requirements.txt | Application dependencies |
| tests/ | Application regression tests |
| security_agent/ | Security review agent |
| security_reports/ | Generated security reports and examples |
| docs/ | DFD and threat modeling documentation |
| evidence/ | Security validation scripts |
| demo/ | Security agent demonstration |
| .github/workflows/ | Automated CI workflows |
| AGENT_CHALLENGE.md | Agent implementation documentation |

## Installation and Setup

### Requirements

- Python 3.10 or higher
- Git
- pip

### 1. Clone the repository

```bash
git clone https://github.com/amiramandour858-lgtm/CyberRange-Security-Review.git
cd CyberRange-Security-Review
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the virtual environment

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Linux or macOS:

```bash
source .venv/bin/activate
```

### 4. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 5. Configure the secret key

Windows PowerShell:

```powershell
$env:SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
```

Linux or macOS:

```bash
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

The application requires a SECRET_KEY environment variable.
Never commit a real secret key to the repository.

### 6. Run the application

```bash
python app.py
```

Open the application at:

http://127.0.0.1:5001

The SQLite database is initialized automatically.

## Security Review and Remediation

The security review covers several application areas.

### Authentication and Session Management

- Password policy enforcement.
- Email validation.
- Parameterized login queries.
- Environment-based secret key configuration.
- Session cleanup.
- Profile role protection.

### Challenges and File Security

- Challenge access control.
- File download protection.
- Search query security.
- Unpublished challenge protection.
- Flag submission security review.

### Teams and API Security

- Authorization review.
- Team membership validation.
- Access control assessment.
- Sensitive information disclosure assessment.

## Threat Modeling

The project uses the STRIDE methodology to classify
security threats.

| Category | Description |
|---|---|
| Spoofing | Impersonating another identity |
| Tampering | Unauthorized data modification |
| Repudiation | Denying previously performed actions |
| Information Disclosure | Unauthorized information exposure |
| Denial of Service | Disruption of application availability |
| Elevation of Privilege | Obtaining unauthorized permissions |

### Documentation

- [Level 1 DFD](docs/dfd-level1.png)
- [Threat Model](docs/threat-model.md)
- [Microsoft Threat Modeling Elements](docs/tmt-elements.md)

## Regression Testing

Regression tests verify that implemented security fixes
continue to work correctly.

Install the scanner dependencies before running the complete
test suite.

```bash
python -m pip install bandit semgrep pip-audit
```

Make sure SECRET_KEY is configured before running tests.

### Run all tests

```bash
python -m pytest -v
```

### Run application tests

```bash
python -m pytest tests -v
```

### Run security agent tests

```bash
python -m pytest security_agent/tests -v
```

### Latest Local Verification

- 49 tests passed.
- 0 tests failed.
- 3 security agent safety checks passed.

These results describe the reviewed project snapshot.
Future changes should be tested again.

## Security Review Agent

The security review agent assists developers and reviewers
in assessing security-related changes in Pull Requests.

### Integrated Scanners

| Scanner | Purpose |
|---|---|
| Bandit | Python static security analysis |
| Semgrep | Security rule-based code analysis |
| pip-audit | Dependency vulnerability assessment |

### Agent Features

- Pull Request change awareness.
- Changed-line filtering.
- Scanner result normalization.
- Duplicate finding correlation.
- Contextual validation.
- STRIDE mapping.
- Severity and confidence assessment.
- Human-approved false-positive tracking.
- Scanner error handling.
- Markdown and JSON report generation.

### Run the Agent Locally

From a feature branch with commits to review:

```bash
python -m security_agent review --repo . --base origin/main --head HEAD --output-dir security_reports
```

### Check Available Scanners

```bash
python -m security_agent scanners
```

### Run Safety Checks

```bash
python -m security_agent self-check
```

### Security Reports

Reports are generated under:

```text
security_reports/
```

Each report includes finding details, evidence,
severity, confidence, STRIDE classification,
potential impact, recommended remediation,
and human-review status.

The repository also contains demonstration reports
for normal execution, approved false positives,
and unavailable scanner scenarios.

## GitHub Actions

The project includes two automated workflows.

### 1. CyberRange Checks

File: `.github/workflows/tests.yml`

- Runs on pushes and Pull Requests.
- Installs application dependencies.
- Generates a temporary testing secret key.
- Executes automated tests.

### 2. Security Review

File: `.github/workflows/security-review.yml`

- Runs on Pull Request events.
- Executes the security review agent.
- Generates security reports.
- Uploads reports as workflow artifacts.
- Provides a job summary.
- Posts a review comment for eligible Pull Requests.

## Human Review Process

1. Create a GitHub Issue.
2. Create a separate branch.
3. Implement and test the proposed fix.
4. Open a Pull Request.
5. Review automated test results.
6. Examine security findings and coverage gaps.
7. Manually validate findings.
8. Obtain human review and approval.
9. Merge approved changes.
10. Verify the main branch and close resolved issues.

The security agent does not automatically modify,
commit, or merge application source code.

## False Positive Management

False-positive decisions require human approval
and a documented justification.

Decisions are recorded in:

`security_agent/false_positive_ledger.json`

Each decision must use an appropriate scope.
Suppressed findings remain visible for auditing.

## Limitations

- Automated analysis may produce false positives
  and false negatives.
- Contextual validation uses heuristic analysis.
- Scanner coverage depends on tool availability.
- Dependency scanning requires advisory database access.
- Templates and JavaScript are outside the current
  scanner coverage.
- Passing tests does not guarantee complete security.
- Manual security review remains necessary.

## Additional Documentation

- [Agent Challenge](AGENT_CHALLENGE.md)
- [Security Agent Documentation](security_agent/README.md)
- [Security Reports](security_reports/)
- [Regression Tests](tests/)
- [Security Evidence](evidence/)

## Academic Purpose

This project was developed for the Secure Software
Development final project to demonstrate practical
secure development, threat modeling, security testing,
remediation, and collaborative code review.
